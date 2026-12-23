package scanner

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"
)

const (
	maxFailures      = 5  // unanswered requests in a row before giving up
	maxPerTemplate   = 3  // visits to addresses that differ only in an identifier
	maxPerDirectory  = 25 // visits to linked addresses in the same directory
	maxUnvisited     = 1000
	maxSitemaps      = 10
	confirmationRuns = 2
)

var errUnavailable = errors.New("scanner: the application does not answer")

// session is one scan or check of an application.
type session struct {
	*client
	sink     Sink
	log      *slog.Logger
	missing  []signature
	failures int
}

// observation is the result of one visit to an address.
type observation struct {
	resp  *response
	page  Page
	gone  bool
	doc   document
	forms []Form
	ops   []operation
}

// newSession checks that the application is up, and learns how it answers for
// addresses that do not exist.
func newSession(ctx context.Context, c *client, sink Sink, log *slog.Logger) (*session, error) {
	s := &session{client: c, sink: sink, log: log}
	random := "/" + strings.ToLower(rand.Text())
	for _, p := range []string{random, random + ".html", random + "/" + strings.ToLower(rand.Text())} {
		if c.excluded(p) {
			continue
		}
		r, err := c.fetch(ctx, p)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errUnavailable, err)
		}
		if r.unavailable() {
			return nil, fmt.Errorf("%w: status %d", errUnavailable, r.status)
		}
		s.missing = append(s.missing, signatureOf(r))
	}
	return s, nil
}

// observe visits p. It returns nil without an error if the visit says nothing
// about the address, for example because of a temporary fault.
func (s *session) observe(ctx context.Context, p string) (*observation, error) {
	r, err := s.fetch(ctx, p)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || r.unavailable() {
		if s.failures++; s.failures >= maxFailures {
			return nil, errUnavailable
		}
		return nil, nil
	}
	s.failures = 0
	if r.status == http.StatusNotFound || r.status == http.StatusGone || (p != "/" && s.looksMissing(r)) {
		return &observation{resp: r, gone: true, page: Page{
			Kind: guessKind(p), Parts: map[Part]string{PartStatus: statusGone},
		}}, nil
	}
	if r.status >= 500 {
		return nil, nil
	}
	o := &observation{resp: r}
	isAPI := false
	switch {
	case strings.HasSuffix(r.mediaType, "html"):
		o.doc = parseHTML(r.body)
		for _, f := range o.doc.forms {
			// An empty action sends the form to the page itself.
			f.Action, _, _ = s.localPath(p, f.Action)
			o.forms = append(o.forms, f)
		}
	case strings.HasSuffix(r.mediaType, "json"):
		o.ops, isAPI = parseOpenAPI(r.body)
	}
	o.page = Page{Kind: kindOf(r, o.doc), Parts: s.fingerprint(r, o.doc, o.forms, isAPI)}
	return o, nil
}

func (s *session) looksMissing(r *response) bool {
	// A HEAD response has no body to compare, so only its status counts.
	if headOnly(r.path) {
		return slices.ContainsFunc(s.missing, func(m signature) bool { return m.status == r.status }) &&
			(r.status >= 300 || strings.HasSuffix(r.mediaType, "html"))
	}
	return slices.ContainsFunc(s.missing, signatureOf(r).matches)
}

func (s *session) record(ctx context.Context, f Finding) {
	f.App, f.Origin, f.Time = s.target.App, OriginScan, time.Now()
	if err := s.sink.RecordFinding(ctx, f); err != nil {
		s.log.Error("could not record finding", "path", f.Path, "error", err)
	}
}

type candidate struct {
	path   string
	source Source
	params []string
}

// scan explores the whole application and returns the new snapshot together
// with what has changed since old, which is nil the first time.
func (s *session) scan(ctx context.Context, old *Snapshot) (*Snapshot, []Change, error) {
	next := &Snapshot{Pages: map[string]Page{}}
	known := map[string]Page{}
	if old != nil {
		known = old.Pages
		maps.Copy(next.Pages, known) // kept for addresses that this scan does not reach
	}
	suspects := map[string]*observation{}
	var added []Change

	var queue, links []candidate
	seen := map[string]bool{}
	templates, directories := map[string]int{}, map[string]int{}
	unvisited := 0

	push := func(p string, source Source, params []string) {
		if seen[p] || s.excluded(p) {
			return
		}
		seen[p] = true
		if source == SourceWordlist || source == SourceRoot || source == SourceKnown {
			queue = append(queue, candidate{p, source, params})
			return
		}
		t, dir := template(p), path.Dir(p)
		if looksLikeAction(p) || templates[t] >= maxPerTemplate || directories[dir] >= maxPerDirectory {
			if unvisited < maxUnvisited {
				unvisited++
				s.record(ctx, Finding{Source: source, Kind: guessKind(p), Method: http.MethodGet, Path: p, QueryParams: params})
			}
			return
		}
		templates[t]++
		directories[dir]++
		links = append(links, candidate{p, source, params})
	}
	pushRef := func(from, ref string, source Source) {
		if p, params, ok := s.localPath(from, ref); ok {
			push(p, source, params)
		}
	}

	push("/", SourceRoot, nil)
	requests, err := s.readHints(ctx, pushRef)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range s.cfg.ExtraPaths {
		pushRef("/", p, SourceWordlist)
	}
	for _, group := range wordlist {
		for _, p := range strings.Fields(group.paths) {
			push(p, SourceWordlist, nil)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(known)) {
		push(p, SourceKnown, nil)
	}

	for ; requests < s.cfg.MaxRequests; requests++ {
		if len(queue) == 0 {
			queue, links = links, nil
		}
		if len(queue) == 0 {
			break
		}
		c := queue[0]
		queue = queue[1:]
		o, err := s.observe(ctx, c.path)
		if err != nil {
			return nil, nil, err
		}
		if o == nil {
			continue
		}
		before, wasKnown := known[c.path]
		if wasKnown {
			if len(diffParts(before.Parts, o.page.Parts, before.Volatile)) > 0 {
				suspects[c.path] = o
			}
		} else if !o.gone {
			next.Pages[c.path] = o.page
			added = append(added, Change{Path: c.path, Kind: ChangeAdded})
		}
		if o.gone {
			continue
		}
		if c.source == SourceOpenAPI {
			o.page.Kind = KindAPI
		}
		method := http.MethodGet
		if headOnly(c.path) {
			method = http.MethodHead
		}
		s.record(ctx, Finding{
			Source: c.source, Kind: o.page.Kind, Method: method, Path: c.path, Visited: true,
			Status: o.resp.status, ContentType: o.resp.mediaType, Forms: o.forms, QueryParams: c.params,
		})
		if l := o.resp.header.Get("Location"); l != "" {
			pushRef(c.path, l, SourceLink)
		}
		for _, l := range slices.Concat(o.doc.links, o.doc.assets) {
			pushRef(c.path, l, SourceLink)
		}
		for _, op := range o.ops {
			if op.method == http.MethodGet && !strings.Contains(op.path, "{") {
				if p, _, ok := s.localPath("/", op.path); ok {
					push(p, SourceOpenAPI, op.params)
				}
				continue
			}
			s.record(ctx, Finding{Source: SourceOpenAPI, Kind: KindAPI, Method: op.method, Path: op.path, QueryParams: op.params})
		}
	}

	changes, err := s.confirm(ctx, next.Pages, suspects)
	if err != nil {
		return nil, nil, err
	}
	// New addresses alone are not an update, since they can be new content.
	if len(changes) > 0 {
		changes = append(changes, added...)
	}
	next.ScannedAt = time.Now()
	return next, changes, nil
}

// readHints reads the files where applications list their own addresses. It
// returns the number of requests used.
func (s *session) readHints(ctx context.Context, push func(from, ref string, source Source)) (int, error) {
	requests := 0
	get := func(p string) ([]byte, error) {
		if s.excluded(p) || requests >= s.cfg.MaxRequests {
			return nil, nil
		}
		requests++
		o, err := s.observe(ctx, p)
		if err != nil || o == nil || o.gone || o.resp.status != http.StatusOK {
			return nil, err
		}
		return o.resp.body, nil
	}
	body, err := get("/robots.txt")
	if err != nil {
		return requests, err
	}
	paths, sitemaps := parseRobots(body)
	for _, p := range paths {
		push("/", p, SourceRobots)
	}
	sitemaps = append(sitemaps, "/sitemap.xml")
	read := map[string]bool{}
	for len(sitemaps) > 0 && len(read) < maxSitemaps {
		p, _, ok := s.localPath("/", sitemaps[0])
		sitemaps = sitemaps[1:]
		if !ok || read[p] {
			continue
		}
		read[p] = true
		body, err := get(p)
		if err != nil {
			return requests, err
		}
		locs, index := parseSitemap(body)
		if index {
			sitemaps = append(sitemaps, locs...)
			continue
		}
		for _, l := range locs {
			push("/", l, SourceSitemap)
		}
	}
	return requests, nil
}

// check looks at a few known pages and updates pages with what it finds.
func (s *session) check(ctx context.Context, pages map[string]Page) ([]Change, error) {
	suspects := map[string]*observation{}
	for _, p := range watched(pages, s.cfg.WatchPages) {
		if s.excluded(p) {
			continue
		}
		o, err := s.observe(ctx, p)
		if err != nil {
			return nil, err
		}
		if o != nil && len(diffParts(pages[p].Parts, o.page.Parts, pages[p].Volatile)) > 0 {
			suspects[p] = o
		}
	}
	return s.confirm(ctx, pages, suspects)
}

// confirm visits pages that differ from what is known again, to tell a real
// change from one that is temporary or happens on every visit. It updates pages.
func (s *session) confirm(ctx context.Context, pages map[string]Page, suspects map[string]*observation) ([]Change, error) {
	if len(suspects) == 0 {
		return nil, nil
	}
	paths := slices.Sorted(maps.Keys(suspects))
	visits := map[string][]*observation{}
	for range confirmationRuns {
		if err := sleep(ctx, s.cfg.ConfirmDelay); err != nil {
			return nil, err
		}
		for _, p := range paths {
			o, err := s.observe(ctx, p)
			if err != nil {
				return nil, err
			}
			if o != nil {
				visits[p] = append(visits[p], o)
			}
		}
	}
	var changes []Change
	for _, p := range paths {
		if len(visits[p]) < confirmationRuns {
			continue // not certain; the next check tries again
		}
		old, first := pages[p], suspects[p]
		var changed, volatile []Part
		for _, part := range diffParts(old.Parts, first.page.Parts, old.Volatile) {
			value := first.page.Parts[part]
			same, reverted := true, false
			for _, o := range visits[p] {
				same = same && o.page.Parts[part] == value
				reverted = reverted || o.page.Parts[part] == old.Parts[part]
			}
			switch {
			case same:
				changed = append(changed, part)
			case !reverted:
				volatile = append(volatile, part)
			}
		}
		if len(changed) == 0 {
			if len(volatile) > 0 {
				old.Volatile = append(slices.Clone(old.Volatile), volatile...)
				pages[p] = old
			}
			continue
		}
		if first.page.Parts[PartStatus] == statusGone && slices.Contains(changed, PartStatus) {
			delete(pages, p)
			changes = append(changes, Change{Path: p, Kind: ChangeRemoved})
			continue
		}
		// What was volatile before the update need not be so after it.
		page := first.page
		page.Volatile = volatile
		pages[p] = page
		changes = append(changes, Change{Path: p, Kind: ChangeModified, Parts: changed})
	}
	return changes, nil
}

// watched picks the pages that are most likely to reveal an update: the start
// page, scripts and style sheets, pages with forms, and then the rest.
func watched(pages map[string]Page, n int) []string {
	rank := func(p string) int {
		parts := pages[p].Parts
		switch {
		case p == "/":
			return 0
		case parts[PartForms] != "":
			return 2
		case parts[PartBody] != "":
			return 3
		case parts[PartAssets] != "":
			return 4
		}
		return 5
	}
	paths := slices.SortedFunc(maps.Keys(pages), func(a, b string) int {
		if d := rank(a) - rank(b); d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	// Leave room for scripts even if there are many forms.
	half := (n + 1) / 2
	var picked, rest []string
	perRank := map[int]int{}
	for _, p := range paths {
		if r := rank(p); perRank[r] < half {
			perRank[r]++
			picked = append(picked, p)
		} else {
			rest = append(rest, p)
		}
	}
	picked = append(picked, rest...)
	return picked[:min(n, len(picked))]
}
