package appmap

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxFields          = 200 // for each endpoint
	maxListedValues    = 20  // for each field, before Values become examples
	maxExampleValues   = 5
	maxTypes           = 10 // request types and redirects for each endpoint
	maxExamples        = 5000
	maxInputsInExample = 200
	// maxSiblings is how many addresses that differ in one segment only may
	// exist before the segment is taken to be a name, as in /blog/{name}.
	maxSiblings = 30
	// unusualShare is the part of an endpoint's sources, one in this many, that
	// must show something new about it. Since the counting of sources stops at
	// maxSources, more than maxSources/unusualShare are never needed.
	unusualShare = 4
)

// observation is one finished request, waiting to be learned from.
type observation struct {
	req         *Request
	source      uint64
	time        time.Time
	took        time.Duration
	status      int
	contentType string
	redirect    []string // template of the target
	otherHost   string   // when the redirect leaves the app
	credentials string
	skip        string // why nothing should be learned
}

// attackRE is a coarse net for requests that must not be learned from. It does
// not block anything, so being too broad only makes learning a bit slower.
var attackRE = regexp.MustCompile(`(?i)` + strings.Join([]string{
	`<\s*(?:script|svg|img|iframe|object|embed)\b`, `\bon(?:error|load|click|mouseover)\s*=`, `javascript:`,
	`\bunion\b.{1,40}\bselect\b`, `['"]\s*(?:or|and)\b.{1,20}=`, `\b(?:sleep|benchmark|pg_sleep|waitfor)\s*\(`,
	`;\s*(?:drop|delete|insert|update)\s`, `\.\.[/\\]`, `/etc/(?:passwd|shadow)`, `\x00`, `\$\{`, `\{\{`,
	`<\?(?:php|xml)`, `\$\(`, "[;|&`]\\s*(?:cat|id|ls|wget|curl|nc|bash|sh|ping|whoami)\\b",
	`^\.(?:env|git|svn|htaccess|aws|ssh)`,
}, "|"))

func looksLikeAttack(req *Request) bool {
	return slices.ContainsFunc(req.Segments, attackRE.MatchString) ||
		slices.ContainsFunc(req.Inputs, func(in Input) bool { return attackRE.MatchString(in.Value) || attackRE.MatchString(in.Name) })
}

func knownMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// observe runs while the request is still being handled, so it only gathers.
func (l *Learner) observe(r *http.Request, req *Request, creds string, w *recorder, start time.Time) {
	o := observation{
		req: req, source: l.core.source(r.RemoteAddr), time: time.Now(), status: w.status(),
		credentials: creds,
	}
	o.took = o.time.Sub(start)
	h := w.Header()
	o.contentType, _, _ = strings.Cut(h.Get("Content-Type"), ";")
	o.contentType = strings.ToLower(strings.TrimSpace(o.contentType))
	if loc := h.Get("Location"); loc != "" && o.status >= 300 && o.status < 400 {
		if u, err := r.URL.Parse(loc); err == nil {
			if u.Host != "" && u.Host != r.Host {
				o.otherHost = u.Host
			} else {
				var target Request
				target.parsePath(u)
				o.redirect = append([]string{}, target.template...)
			}
		}
	}
	switch {
	case !knownMethod(req.Method):
		o.skip = "other method"
	case l.cfg.Suspicious != nil && l.cfg.Suspicious(r):
		o.skip = "flagged as an attack"
	case len(req.Problems) > 0:
		o.skip = string(req.Problems[0])
	}
	select {
	case l.core.queue <- o:
	default: // Learning must never slow the app down, so the rest is let go.
	}
}

func credentials(r *http.Request) string {
	if a := r.Header.Get("Authorization"); a != "" {
		scheme, _, _ := strings.Cut(a, " ")
		switch s := strings.ToLower(scheme); s {
		case "basic", "bearer":
			return s
		}
		return "other"
	}
	if r.Header.Get("Cookie") != "" {
		return "cookie"
	}
	return "none"
}

func (c *core) learn(o observation) {
	// Checked here rather than in observe, where the visitor would wait for it.
	if o.skip == "" && looksLikeAttack(o.req) {
		o.skip = "looks like an attack"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if o.skip != "" {
		c.skipped[o.skip]++
		c.dirty = true
		return
	}
	e := c.matcher.Match(o.req)
	// Scanners and typos make apps answer with errors all the time, so an
	// error says something about an endpoint but never creates one.
	if o.status >= 400 {
		if e != nil && !o.time.Before(e.LearningSince) {
			count(&e.Behaviour.Statuses, o.status)
			c.touch(o.time)
		}
		return
	}
	if e == nil {
		if e = c.create(o.req.Method, o.req.template); e == nil {
			c.skipped["the map is full"]++
			return
		}
		e.LearningSince = o.time
		if c.foldNames(e) {
			e = c.matcher.Match(o.req)
		}
	}
	if o.time.Before(e.LearningSince) {
		return // from before the app was updated
	}
	if e.LearningSince.IsZero() {
		e.LearningSince = o.time // known from the scanner only
	}
	c.touch(o.time)

	few := c.cfg.MinSources
	e.Seen.add(o.source, o.time, few, max(few, maxSources))
	need := c.need(e)
	b := &e.Behaviour
	count(&b.Statuses, o.status)
	count(&b.Credentials, o.credentials)
	if o.contentType != "" && (len(b.ResponseTypes) < maxTypes || b.ResponseTypes[o.contentType] > 0) {
		count(&b.ResponseTypes, o.contentType)
	}
	if o.req.MediaType != "" {
		c.fact(&b.RequestTypes, o.req.MediaType, o, need)
	}
	if o.redirect != nil {
		c.fact(&b.Redirects, joinTemplate(o.redirect), o, need)
	} else if o.otherHost != "" {
		c.fact(&b.Redirects, o.otherHost, o, need)
	}
	if o.req.BodySize > 0 {
		b.MaxBody.raise(o.source, float64(roundSize(int(o.req.BodySize))), few)
	}
	if o.status != http.StatusSwitchingProtocols {
		b.AvgMillis += (float64(o.took.Microseconds())/1000 - b.AvgMillis) / float64(e.Seen.Count)
	}

	in := o.req.InputsFor(e)
	seen := map[*Field]bool{}
	for _, i := range in {
		f := e.Field(i.Location, i.Name)
		if f == nil {
			if len(e.Fields) >= maxFields && !dropWeakest(e) {
				continue
			}
			f = newField(e, i)
			e.Fields = append(e.Fields, f)
		}
		if seen[f] {
			f.Repeated = true
		} else {
			c.see(&f.Seen, o, need, max(need, maxSources))
			seen[f] = true
		}
		c.learnValue(e, f, i, o)
	}
	c.keepExample(e, in, o)
	c.settle(e)
}

// need returns how many sources must show something new about e, such as a
// field. When many already use the endpoint, a few who do something else are
// unusual rather than normal, and it would be cheap for one person to be a few.
func (c *core) need(e *Endpoint) int {
	return max(c.cfg.MinSources, e.Seen.Sources/unusualShare)
}

// see adds an observation to the evidence for something about an endpoint.
func (c *core) see(ev *Evidence, o observation, need, track int) {
	ev.add(o.source, o.time, need, track)
	ev.confirmInTime(c.cfg.MinSources)
}

func count[K comparable](m *map[K]int64, k K) {
	if *m == nil {
		*m = map[K]int64{}
	}
	(*m)[k]++
}

// fact adds evidence for one of a few alternatives.
func (c *core) fact(m *map[string]*Evidence, k string, o observation, need int) {
	if *m == nil {
		*m = map[string]*Evidence{}
	}
	ev := (*m)[k]
	if ev == nil {
		if len(*m) >= maxTypes {
			return
		}
		ev = &Evidence{}
		(*m)[k] = ev
	}
	c.see(ev, o, need, need)
}

// dropWeakest makes room for a new field, so that someone who sends lots of
// made-up fields can't keep real ones out.
func dropWeakest(e *Endpoint) bool {
	i := -1
	for j, f := range e.Fields {
		if !f.Seen.Confirmed && (i < 0 || f.Seen.Last.Before(e.Fields[i].Seen.Last)) {
			i = j
		}
	}
	if i < 0 {
		return false
	}
	e.Fields = slices.Delete(e.Fields, i, i+1)
	return true
}

// people are path segments whose next segment tells who someone is.
var people = wordSet(`users members people persons customers profiles profile
	accounts account employees patients students authors användare anvandare
	kunder kund medlemmar medlem personer profil konton anställda anstallda`)

func newField(e *Endpoint, in Input) *Field {
	f := &Field{Location: in.Location, Name: in.Name}
	switch in.Location {
	case InCookie:
		f.Sensitive = true
	case InPath:
		if i, _ := strconv.Atoi(in.Name); i >= 2 {
			before := splitTemplate(e.Path)[i-2]
			f.Sensitive = sensitiveName(before) || slices.ContainsFunc(splitWords(before), func(w string) bool { return people[w] })
		}
	default:
		f.Sensitive = sensitiveName(in.Name)
	}
	return f
}

func (c *core) learnValue(e *Endpoint, f *Field, in Input, o observation) {
	few, need := c.cfg.MinSources, c.need(e)
	if !f.Sensitive && sensitiveValue(in.Value) {
		f.Sensitive = true
		f.Values, f.ValuesPartial = nil, false
		f.Lowest, f.Highest = Limit{}, Limit{}
		for _, ex := range c.examples[e] {
			ex.mask(f)
		}
	}
	if f.Kinds == nil {
		f.Kinds = map[Kind]*Evidence{}
	}
	if f.Kinds[in.Kind] == nil {
		f.Kinds[in.Kind] = &Evidence{}
	}
	c.see(f.Kinds[in.Kind], o, need, need)
	f.MaxLength.raise(o.source, float64(roundSize(in.Length)), few)
	if f.Sensitive || in.Kind == KindEmpty || in.Kind == KindNull {
		return
	}
	if in.Kind == KindInteger || in.Kind == KindDecimal {
		if v, err := strconv.ParseFloat(strings.Replace(in.Value, ",", ".", 1), 64); err == nil {
			f.Highest.raise(o.source, v, few)
			f.Lowest.lower(o.source, v, few)
		}
	}
	if !storable(in.Kind, in.Value) {
		f.toExamples()
		return
	}
	i := slices.IndexFunc(f.Values, func(v *Value) bool { return v.Value == in.Value })
	if i < 0 {
		if f.ValuesPartial && len(f.Values) >= maxExampleValues {
			return
		}
		if len(f.Values) >= maxListedValues {
			f.toExamples()
			return
		}
		i = len(f.Values)
		f.Values = append(f.Values, &Value{Value: in.Value})
	}
	c.see(&f.Values[i].Seen, o, need, need)
}

// toExamples gives up on listing every value and keeps the most common ones.
func (f *Field) toExamples() {
	if f.ValuesPartial {
		return
	}
	f.ValuesPartial = true
	slices.SortStableFunc(f.Values, func(a, b *Value) int { return cmp.Compare(b.Seen.Count, a.Seen.Count) })
	f.Values = slices.Clip(f.Values[:min(len(f.Values), maxExampleValues)])
}

func (c *core) keepExample(e *Endpoint, in []Input, o observation) {
	limit := c.cfg.ExamplesPerEndpoint
	// An example with some inputs left out would mislead a replay.
	if limit <= 0 || len(in) > maxInputsInExample {
		return
	}
	id := make([]byte, 8)
	rand.Read(id)
	ex := &Example{
		ID: hex.EncodeToString(id), Time: o.time, Source: fmt.Sprintf("%016x", o.source),
		Method: e.Method, Path: e.Path, Status: o.status, MediaType: o.req.MediaType,
	}
	for _, i := range in {
		f := e.Field(i.Location, i.Name)
		x := ExampleInput{Location: i.Location, Name: i.Name, Kind: i.Kind, Value: i.Value, Length: i.Length}
		// A field that did not fit on the map has not been judged.
		if f == nil || f.Sensitive || !storable(i.Kind, i.Value) {
			x.mask()
		}
		ex.Inputs = append(ex.Inputs, x)
	}

	list := c.examples[e]
	// One busy visitor may only fill part of the list.
	first, own := -1, 0
	for i, x := range list {
		if x.Source == ex.Source {
			if own++; first < 0 {
				first = i
			}
		}
	}
	switch {
	case own > 0 && own >= max(limit/5, 1):
		list = slices.Delete(list, first, first+1)
	case len(list) >= limit:
		list = slices.Delete(list, 0, len(list)-limit+1)
	default:
		c.makeRoomForExample()
		list = c.examples[e]
	}
	c.examples[e] = append(list, ex)
}

// makeRoomForExample keeps the total down by taking from the endpoint that has
// the most.
func (c *core) makeRoomForExample() {
	total := 0
	var most *Endpoint
	for e, list := range c.examples {
		total += len(list)
		if most == nil || len(list) > len(c.examples[most]) {
			most = e
		}
	}
	if total >= maxExamples {
		c.examples[most] = slices.Delete(c.examples[most], 0, 1)
	}
}

func (x *ExampleInput) mask() {
	if x.Kind == KindEmpty || x.Kind == KindNull || x.Kind == KindFile {
		return // nothing to hide
	}
	x.Value, x.Length, x.Masked = "", roundSize(x.Length), true
}

func (ex *Example) mask(f *Field) {
	for i := range ex.Inputs {
		if x := &ex.Inputs[i]; x.Location == f.Location && x.Name == f.Name && !x.Masked {
			x.mask()
		}
	}
}

func (ex *Example) clone() Example {
	cp := *ex
	cp.Inputs = slices.Clone(ex.Inputs)
	return cp
}

// create adds an endpoint. When the map is full, the least recently used one
// that is still unconfirmed has to go. It returns nil when there is none.
func (c *core) create(method string, segs []string) *Endpoint {
	if len(c.matcher.exact) >= c.cfg.MaxEndpoints {
		var oldest *Endpoint
		for _, e := range c.matcher.exact {
			if !c.worthKeeping(e) && (oldest == nil || e.Seen.Last.Before(oldest.Seen.Last)) {
				oldest = e
			}
		}
		if oldest == nil {
			return nil
		}
		c.drop(oldest)
	}
	e := &Endpoint{Method: method, Path: joinTemplate(segs), State: StateLearning}
	c.matcher.add(e)
	return e
}

func (c *core) drop(e *Endpoint) {
	c.matcher.remove(e)
	delete(c.examples, e)
}

// worthKeeping reports whether e is more than something a few visitors tried.
// Only these are written to disk, since the path itself may otherwise hold
// something private.
func (c *core) worthKeeping(e *Endpoint) bool {
	return e.Seen.Confirmed || e.Scan != nil || e.State == StateRelearning
}

// settle works out the state of e and whether its evidence is enough, which
// also depends on settings that may have changed.
func (c *core) settle(e *Endpoint) {
	switch {
	case e.Seen.Confirmed && e.Seen.Count >= int64(c.cfg.MinRequests):
		e.State = StateLearned
	case e.State == StateRelearning:
	case e.Seen.Count == 0 && e.Scan != nil:
		e.State = StateScanned
	default:
		e.State = StateLearning
	}
}

// foldNames looks for a segment of the new endpoint e where the map has got so
// many alternatives that it must be a name, and folds those endpoints into one
// with {name}. Pages that the scanner found, or that take other methods too,
// have a meaning of their own and are left alone.
func (c *core) foldNames(e *Endpoint) bool {
	segs := splitTemplate(e.Path)
	for i, seg := range segs {
		if isPlaceholder(seg) {
			continue
		}
		var group []*Endpoint
		for _, o := range c.matcher.exact {
			if o.Method == e.Method && o.Scan == nil && o.State != StateRelearning &&
				differsOnlyAt(splitTemplate(o.Path), segs, i) && !c.hasOtherMethods(o) {
				group = append(group, o)
			}
		}
		if c.independent(group) <= maxSiblings {
			continue
		}
		tmpl := slices.Clone(segs)
		tmpl[i] = namePlaceholder
		into := c.matcher.exact[endpointKey(e.Method, joinTemplate(tmpl))]
		if into == nil {
			into = &Endpoint{Method: e.Method, Path: joinTemplate(tmpl)}
			c.matcher.add(into)
		}
		for _, o := range group {
			c.fold(o, into, i)
		}
		c.settle(into)
		return true
	}
	return false
}

// independent counts endpoints without the ones that a few visitors alone could
// have made up. Otherwise someone who asks for enough addresses of their own, in
// an app that answers them all, could fold real pages into a {name}.
func (c *core) independent(group []*Endpoint) int {
	bySource := map[uint64]int{}
	for _, e := range group {
		if e.Seen.Confirmed {
			continue
		}
		for _, source := range e.Seen.Hashes {
			bySource[source]++
		}
	}
	busiest := slices.SortedFunc(maps.Keys(bySource), func(a, b uint64) int { return bySource[b] - bySource[a] })
	few := busiest[:min(len(busiest), c.cfg.MinSources-1)]
	n := 0
	for _, e := range group {
		if e.Seen.Confirmed || slices.ContainsFunc(e.Seen.Hashes, func(source uint64) bool { return !slices.Contains(few, source) }) {
			n++
		}
	}
	return n
}

func (c *core) hasOtherMethods(e *Endpoint) bool {
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if m != e.Method && c.matcher.exact[endpointKey(m, e.Path)] != nil {
			return true
		}
	}
	return false
}

func differsOnlyAt(a, b []string, i int) bool {
	return len(a) == len(b) && !isPlaceholder(a[i]) && slices.Equal(a[:i], b[:i]) && slices.Equal(a[i+1:], b[i+1:])
}

// fold moves what is known about e into another endpoint, where segment i of
// the path is a field.
func (c *core) fold(e, into *Endpoint, i int) {
	few, need := c.cfg.MinSources, max(c.need(e), c.need(into))
	track := max(need, maxSources)
	name := splitTemplate(e.Path)[i]

	if into.LearningSince.IsZero() || (e.Seen.Count > 0 && e.LearningSince.Before(into.LearningSince)) {
		into.LearningSince = e.LearningSince
	}
	if n := into.Seen.Count + e.Seen.Count; n > 0 {
		a, b := &into.Behaviour, e.Behaviour
		a.AvgMillis = (a.AvgMillis*float64(into.Seen.Count) + b.AvgMillis*float64(e.Seen.Count)) / float64(n)
	}
	into.Behaviour.merge(e.Behaviour, few, need)

	// The path field is new: before this, the name was part of the path.
	if e.Seen.Count > 0 {
		in := Input{Location: InPath, Name: strconv.Itoa(i + 1)}
		pf := into.Field(in.Location, in.Name)
		if pf == nil {
			pf = newField(into, in)
			pf.Kinds = map[Kind]*Evidence{}
			pf.ValuesPartial = !pf.Sensitive
			into.Fields = append(into.Fields, pf)
		}
		pf.Seen.merge(e.Seen, need, track)
		kind := classify(name)
		if pf.Kinds[kind] == nil {
			pf.Kinds[kind] = &Evidence{}
		}
		pf.Kinds[kind].merge(e.Seen, need, need)
		for _, src := range e.Seen.stillKnown(few) {
			pf.MaxLength.raise(src, float64(roundSize(len(name))), few)
		}
		for _, ex := range c.examples[e] {
			x := ExampleInput{Location: InPath, Name: in.Name, Kind: kind, Value: name, Length: len(name)}
			if pf.Sensitive || !storable(kind, name) {
				x.mask()
			}
			ex.Path = into.Path
			ex.Inputs = append([]ExampleInput{x}, ex.Inputs...)
		}
	}
	into.Seen.merge(e.Seen, few, track)

	for _, f := range e.Fields {
		if g := into.Field(f.Location, f.Name); g != nil {
			g.merge(f, few, need, track)
		} else if len(into.Fields) < maxFields {
			into.Fields = append(into.Fields, f)
		}
	}
	list := append(c.examples[into], c.examples[e]...)
	slices.SortStableFunc(list, func(a, b *Example) int { return a.Time.Compare(b.Time) })
	if over := len(list) - c.cfg.ExamplesPerEndpoint; over > 0 {
		list = slices.Clone(list[over:])
	}
	c.drop(e)
	if len(list) > 0 {
		c.examples[into] = list
	}
	for _, f := range into.Fields {
		if f.Sensitive {
			for _, ex := range list {
				ex.mask(f)
			}
		}
	}
}

// stillKnown returns the sources behind ev. When they are no longer tracked it
// returns made-up ones, since what matters then is that they were enough.
func (ev *Evidence) stillKnown(need int) []uint64 {
	if len(ev.Hashes) > 0 || !ev.Confirmed {
		return ev.Hashes
	}
	s := make([]uint64, need)
	for i := range s {
		s[i] = uint64(i)
	}
	return s
}

func (b *Behaviour) merge(o Behaviour, few, need int) {
	mergeCounts(&b.Statuses, o.Statuses)
	mergeCounts(&b.ResponseTypes, o.ResponseTypes)
	mergeCounts(&b.Credentials, o.Credentials)
	mergeFacts(&b.RequestTypes, o.RequestTypes, need)
	mergeFacts(&b.Redirects, o.Redirects, need)
	b.MaxBody.merge(o.MaxBody, few, (*Limit).raise)
}

func mergeCounts[K comparable](m *map[K]int64, o map[K]int64) {
	for k, n := range o {
		if *m == nil {
			*m = map[K]int64{}
		}
		(*m)[k] += n
	}
}

func mergeFacts[K comparable](m *map[K]*Evidence, o map[K]*Evidence, need int) {
	for k, ev := range o {
		if *m == nil {
			*m = map[K]*Evidence{}
		}
		if (*m)[k] == nil {
			(*m)[k] = &Evidence{}
		}
		(*m)[k].merge(*ev, need, need)
	}
}

func (l *Limit) merge(o Limit, need int, add func(*Limit, uint64, float64, int)) {
	before := *l
	for _, r := range o.Reached {
		add(l, r.Source, r.Value, need)
	}
	// What was steady on either side still is, if it is where the limit ended up.
	l.Steady = 0
	for _, side := range []Limit{before, o} {
		if side.Confirmed && side.Value == l.Value {
			l.Steady += side.Steady
		}
	}
}

func (f *Field) merge(o *Field, few, need, track int) {
	f.Seen.merge(o.Seen, need, track)
	f.Repeated = f.Repeated || o.Repeated
	mergeFacts(&f.Kinds, o.Kinds, need)
	f.MaxLength.merge(o.MaxLength, few, (*Limit).raise)
	if f.Sensitive || o.Sensitive {
		f.Sensitive = true
		f.Values, f.ValuesPartial = nil, false
		f.Lowest, f.Highest = Limit{}, Limit{}
		return
	}
	f.Highest.merge(o.Highest, few, (*Limit).raise)
	f.Lowest.merge(o.Lowest, few, (*Limit).lower)
	for _, v := range o.Values {
		i := slices.IndexFunc(f.Values, func(w *Value) bool { return w.Value == v.Value })
		if i < 0 {
			f.Values = append(f.Values, v)
		} else {
			f.Values[i].Seen.merge(v.Seen, need, need)
		}
	}
	if o.ValuesPartial || f.ValuesPartial || len(f.Values) > maxListedValues {
		f.ValuesPartial = false
		f.toExamples()
	}
}
