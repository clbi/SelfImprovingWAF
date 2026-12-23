package rules

import (
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"
)

// candidate is what the current map or a finding says about one rule.
type candidate struct {
	kind     Kind
	endpoint Endpoint
	field    FieldRef
	// cond is nil when the map speaks against having the rule at all, for
	// example when a field turns out to hold any text.
	cond *Condition
	// observed is cond without headroom.
	observed Condition
	evidence Evidence
	// growing is set for limits that still move. They are not worth proposing,
	// but do not speak against a rule that already covers them.
	growing bool
}

// settles reports whether old needs no change to agree with the candidate. A
// range or length that still covers everything observed is left alone, even
// if a rule written today would leave a wider margin.
func (c *candidate) settles(old Condition) bool {
	if c.cond == nil {
		return false
	}
	switch compare(old, *c.cond) {
	case same:
		return true
	case looser:
		return c.kind == KindLimits && compare(old, c.observed) != looser
	}
	return false
}

// fromMap derives the candidates for learned rules. Things the map does not
// mention give no candidate, which leaves existing rules as they are.
func fromMap(app string, snap Snapshot, cfg AppConfig) (map[string]*candidate, error) {
	out := make(map[string]*candidate)
	add := func(c *candidate) error {
		id := ruleID(app, c.kind, c.endpoint, c.field)
		if _, taken := out[id]; taken {
			return fmt.Errorf("the map of app %q describes %s twice", app, c.endpoint)
		}
		out[id] = c
		return nil
	}

	// Group by path, since methods and overlaps are per path.
	type pathInfo struct {
		pattern   pattern
		path      string
		endpoints []MapEndpoint
	}
	byKey := make(map[string]*pathInfo)
	var paths []*pathInfo
	for _, e := range snap.Endpoints {
		p := parsePattern(e.Path)
		info := byKey[p.key()]
		if info == nil {
			info = &pathInfo{pattern: p, path: e.Path}
			byKey[p.key()] = info
			paths = append(paths, info)
		}
		info.endpoints = append(info.endpoints, e)
	}
	slices.SortFunc(paths, func(a, b *pathInfo) int { return strings.Compare(a.path, b.path) })

	for _, c := range fromCookies(snap, cfg) {
		if err := add(c); err != nil {
			return nil, err
		}
	}

	var known []string
	for _, info := range paths {
		known = append(known, info.path)
		var except []string
		for _, other := range paths {
			if info.pattern.yieldsTo(other.pattern) {
				except = append(except, other.path)
			}
		}

		var methods []string
		for _, e := range info.endpoints {
			methods = append(methods, e.Method)
			if e.Method == http.MethodGet {
				methods = append(methods, http.MethodHead)
			}
			for _, c := range fromEndpoint(e, except, cfg) {
				if err := add(c); err != nil {
					return nil, err
				}
			}
		}
		slices.Sort(methods)
		cond := Condition{Except: except, Methods: slices.Compact(methods)}
		c := &candidate{kind: KindMethod, endpoint: Endpoint{Path: info.path}, cond: &cond, observed: cond}
		c.evidence = combine(info.endpoints)
		if err := add(c); err != nil {
			return nil, err
		}
	}

	if len(known) > 0 {
		cond := Condition{Paths: known}
		c := &candidate{kind: KindUnknownPath, cond: &cond, observed: cond}
		c.evidence = combine(snap.Endpoints)
		if err := add(c); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func fromEndpoint(e MapEndpoint, except []string, cfg AppConfig) []*candidate {
	evidence := Evidence{Since: e.LearnedSince, LastSeen: e.LastSeen, Sources: e.Sources, Requests: e.Requests}

	fields := []FieldRef{}
	var out []*candidate
	for _, f := range e.Fields {
		if checkedForUnknown(f.In) {
			fields = append(fields, f.FieldRef)
		}
		if f.In != InCookie {
			out = append(out, fromField(e.Endpoint, f, except, evidence, cfg)...)
		}
	}

	slices.SortFunc(fields, func(a, b FieldRef) int {
		return strings.Compare(a.In+"\x00"+a.Name, b.In+"\x00"+b.Name)
	})
	cond := Condition{Except: except, Fields: slices.Compact(fields)}
	return append(out, &candidate{
		kind: KindUnknownField, endpoint: e.Endpoint, cond: &cond, observed: cond,
		evidence: evidence,
	})
}

// fromField derives the rules on the type and limits of one field.
func fromField(e Endpoint, f MapField, except []string, evidence Evidence, cfg AppConfig) []*candidate {
	evidence.Sources = f.Sources
	if f.FirstSeen.After(evidence.Since) {
		evidence.Since = f.FirstSeen
	}
	base := candidate{endpoint: e, field: f.FieldRef, evidence: evidence}
	var out []*candidate
	if len(f.Types) > 0 {
		c := base
		c.kind = KindType
		if !slices.Contains(f.Types, TypeString) {
			types := slices.Clone(f.Types)
			slices.Sort(types)
			c.cond = &Condition{Except: except, Types: slices.Compact(types)}
			c.observed = *c.cond
		}
		out = append(out, &c)
	}
	if limits, observed, ok := limitsOf(f, cfg.Headroom); ok {
		c := base
		c.kind = KindLimits
		c.growing = f.SteadyFor < cfg.MinSources
		limits.Except, observed.Except = except, except
		c.cond, c.observed = &limits, observed
		out = append(out, &c)
	}
	return out
}

// fromCookies derives rules on cookies. A browser sends the same cookies to
// every address, so one rule covers the whole app.
func fromCookies(snap Snapshot, cfg AppConfig) []*candidate {
	type cookie struct {
		field     MapField
		endpoints []MapEndpoint
	}
	byRef := make(map[FieldRef]*cookie)
	var order []*cookie
	for _, e := range snap.Endpoints {
		for _, f := range e.Fields {
			if f.In != InCookie {
				continue
			}
			c := byRef[f.FieldRef]
			if c == nil {
				c = &cookie{field: f}
				byRef[f.FieldRef] = c
				order = append(order, c)
			} else {
				steady := max(c.field.SteadyFor, f.SteadyFor)
				c.field.Widen(f)
				// The values are the same everywhere, so what is steady on one
				// address is not made less so by a rarely used one.
				c.field.SteadyFor = steady
			}
			c.endpoints = append(c.endpoints, e)
		}
	}
	var out []*candidate
	for _, c := range order {
		evidence := combine(c.endpoints)
		for _, e := range c.endpoints {
			evidence.Endpoints = append(evidence.Endpoints, e.Endpoint)
		}
		// How long it has been observed is up to the endpoints, not to when it
		// first reached the latest of them.
		c.field.FirstSeen = time.Time{}
		out = append(out, fromField(Endpoint{}, c.field, nil, evidence, cfg)...)
	}
	return out
}

// limitsOf gives the range and length for a field, with and without headroom.
func limitsOf(f MapField, headroom float64) (limits, observed Condition, ok bool) {
	// Numbers that identify things keep growing, so a range would soon be wrong.
	if f.Min != nil && f.Max != nil && f.In != InPath && !looksLikeID(f.Name) {
		observed.Min, observed.Max = f.Min, f.Max
		margin := max(math.Abs(*f.Min), math.Abs(*f.Max)) * headroom
		low, high := *f.Min-margin, *f.Max+margin
		if *f.Min >= 0 {
			// Whether a number may be negative is worth keeping.
			low = max(low, 0)
		}
		if *f.Max <= 0 {
			high = min(high, 0)
		}
		if margin >= 1 {
			low, high = math.Floor(low), math.Ceil(high)
		}
		limits.Min, limits.Max = &low, &high
		ok = true
	}
	if f.MaxLength != nil {
		observed.MaxLength = f.MaxLength
		length := int(math.Ceil(float64(*f.MaxLength) * (1 + headroom)))
		limits.MaxLength = &length
		ok = true
	}
	return limits, observed, ok
}

func looksLikeID(name string) bool {
	if i := strings.LastIndexAny(name, ".[]"); i >= 0 {
		name = name[i+1:]
	}
	return strings.EqualFold(name, "id") || strings.HasSuffix(strings.ToLower(name), "_id") ||
		strings.HasSuffix(strings.ToLower(name), "-id") || strings.HasSuffix(name, "Id") || strings.HasSuffix(name, "ID")
}

// combine gives evidence for a statement about several endpoints. It is only
// as strong as the newest and least seen of them.
func combine(endpoints []MapEndpoint) Evidence {
	ev := Evidence{Sources: math.MaxInt}
	for _, e := range endpoints {
		if e.LearnedSince.After(ev.Since) {
			ev.Since = e.LearnedSince
		}
		if e.LastSeen.After(ev.LastSeen) {
			ev.LastSeen = e.LastSeen
		}
		ev.Sources = min(ev.Sources, e.Sources)
		ev.Requests += e.Requests
	}
	return ev
}

// fromFindings derives the candidates for access rules.
func fromFindings(app string, findings []Finding, cfg AppConfig) map[string]*candidate {
	out := make(map[string]*candidate)
	for _, f := range findings {
		// An access rule on "/" would close the whole app.
		if !f.Sensitive || len(literalPath(f.Path)) == 0 {
			continue
		}
		var path strings.Builder
		for _, s := range literalPath(f.Path) {
			path.WriteString("/" + s.Text)
		}
		cond := Condition{Networks: cfg.AccessNetworks}
		c := &candidate{
			kind: KindAccess, endpoint: Endpoint{Path: path.String()}, cond: &cond, observed: cond,
			evidence: Evidence{Since: f.FoundAt, Reason: f.Reason},
		}
		out[ruleID(app, c.kind, c.endpoint, c.field)] = c
	}
	return out
}
