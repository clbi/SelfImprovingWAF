package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/clbi/SelfImprovingWAF/internal/appmap"
	"github.com/clbi/SelfImprovingWAF/internal/rules"
	"github.com/clbi/SelfImprovingWAF/internal/scanner"
)

// ruleSource translates the maps to what the rule engine works with. Requests
// are read by the map's own parser, so that rules and map never disagree on
// what a request contains.
type ruleSource struct{ maps map[string]*appmap.Learner }

func (s ruleSource) learner(app string) (*appmap.Learner, error) {
	if l := s.maps[app]; l != nil {
		return l, nil
	}
	return nil, fmt.Errorf("app %s has no map", app)
}

// Parse implements rules.Parser.
func (ruleSource) Parse(_ string, r *http.Request) (rules.Request, error) {
	req := appmap.ReadRequest(r, 0)
	out := rules.Request{Method: req.Method, Path: rulePath(req.Segments)}
	// What is odd about the path is said by Loose and Ambiguous instead.
	out.Incomplete = slices.ContainsFunc(req.Problems, func(p appmap.Problem) bool { return p != appmap.ProblemPath })
	loose, ambiguous := loosePath(req.Segments)
	out.Ambiguous = ambiguous
	if !slices.Equal(loose, req.Segments) {
		out.Loose = rulePath(loose)
	}
	for _, in := range req.Inputs {
		out.Fields = append(out.Fields, rules.FieldValue{
			In: ruleLocation(in.Location), Name: in.Name, Value: ruleValue(in.Kind, in.Value),
		})
	}
	if req.Opaque && req.MediaType != "" {
		out.Fields = append(out.Fields, opaqueBody(req.MediaType))
	}
	return out, nil
}

// opaqueBody stands for a body that has no fields to look at, such as an image.
// Counting its type as a field lets a rule on unknown fields stop content that
// the app does not normally get, such as XML where it gets JSON.
func opaqueBody(mediaType string) rules.FieldValue {
	return rules.FieldValue{In: rules.InBody, Name: "{" + mediaType + "}", Value: rules.Value{Type: rules.TypeString}}
}

// rulePath classifies each segment, since the type matters to rules on its
// placeholder.
func rulePath(segments []string) []rules.Value {
	var out []rules.Value
	for _, seg := range (&appmap.Request{Segments: segments}).InputsFor(anyPath(len(segments))) {
		out = append(out, ruleValue(seg.Kind, seg.Value))
	}
	return rootPath(out)
}

// maxDecoding is how many times a path that is encoded over and over is decoded.
const maxDecoding = 3

// loosePath reads a path as a forgiving server would: decoded again, without
// empty segments or parameters, and with ".." followed. It is ambiguous when
// servers disagree so much that access rules cannot tell what it leads to.
func loosePath(segments []string) (loose []string, ambiguous bool) {
	for _, seg := range segments {
		for i := 0; strings.Contains(seg, "%"); i++ {
			next, err := url.PathUnescape(seg)
			if err != nil || next == seg {
				break
			}
			if i == maxDecoding {
				return segments, true
			}
			seg = next
		}
		ambiguous = ambiguous || strings.ContainsAny(seg, "/\\\x00")
		for part := range strings.FieldsFuncSeq(seg, func(r rune) bool { return r == '/' || r == '\\' }) {
			switch part, _, _ = strings.Cut(part, ";"); part {
			case "", ".":
			case "..":
				ambiguous = true
				loose = loose[:max(len(loose)-1, 0)]
			default:
				loose = append(loose, part)
			}
		}
	}
	return loose, ambiguous
}

// anyPath is an endpoint where every segment is a placeholder, which makes the
// parser classify all of them.
func anyPath(segments int) *appmap.Endpoint {
	return &appmap.Endpoint{Path: strings.Repeat("/{name}", segments)}
}

// rootPath gives "/" the form that the rule engine expects.
func rootPath(path []rules.Value) []rules.Value {
	if len(path) == 0 {
		return []rules.Value{{}}
	}
	return path
}

func ruleLocation(loc appmap.Location) string {
	switch loc {
	case appmap.InPath:
		return rules.InPath
	case appmap.InQuery:
		return rules.InQuery
	case appmap.InCookie:
		return rules.InCookie
	}
	return rules.InBody // forms and JSON
}

// ruleType leaves out differences between texts that are too vague to block on.
func ruleType(k appmap.Kind) string {
	switch k {
	case appmap.KindInteger:
		return rules.TypeInteger
	case appmap.KindDecimal:
		return rules.TypeNumber
	case appmap.KindBool:
		return rules.TypeBoolean
	case appmap.KindWord, appmap.KindText, appmap.KindToken:
		return rules.TypeString
	}
	return string(k)
}

func ruleValue(k appmap.Kind, text string) rules.Value {
	if k == appmap.KindDecimal {
		text = strings.Replace(text, ",", ".", 1) // the map accepts both
	}
	return rules.Value{Text: text, Type: ruleType(k)}
}

// Snapshot implements rules.MapSource. It only holds endpoints that are fully
// learned, and only what enough independent sources have shown.
func (s ruleSource) Snapshot(_ context.Context, app string) (rules.Snapshot, error) {
	l, err := s.learner(app)
	if err != nil {
		return rules.Snapshot{}, err
	}
	return ruleSnapshot(l.Snapshot()), nil
}

func ruleSnapshot(m *appmap.Map) rules.Snapshot {
	// A rule on the methods of a path needs to know all of them, so a path
	// waits until every method in real use on it is learned.
	waiting := map[string]bool{}
	for _, e := range m.Endpoints {
		if e.State != appmap.StateLearned && (e.Seen.Confirmed || e.State == appmap.StateRelearning) {
			waiting[shape(e.Path)] = true
		}
	}
	// The map can tell /x/{id} from /x/{uuid}, but the rule engine cannot.
	type key struct{ method, shape string }
	groups := map[key][]*appmap.Endpoint{}
	var order []key
	for _, e := range m.Endpoints {
		k := key{e.Method, shape(e.Path)}
		if e.State != appmap.StateLearned || waiting[k.shape] {
			continue
		}
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], e)
	}
	var out rules.Snapshot
	for _, k := range order {
		out.Endpoints = append(out.Endpoints, ruleEndpoint(groups[k]))
	}
	return out
}

// ruleEndpoint describes endpoints that only differ in their placeholders as
// one that allows what any of them does.
func ruleEndpoint(group []*appmap.Endpoint) rules.MapEndpoint {
	template := ruleTemplate(group)
	out := rules.MapEndpoint{Endpoint: rules.Endpoint{Method: group[0].Method, Path: strings.Join(template, "/")}}
	fields := map[rules.FieldRef]*rules.MapField{}
	var order []rules.FieldRef
	for i, e := range group {
		if i == 0 || e.LearningSince.After(out.LearnedSince) {
			out.LearnedSince = e.LearningSince
		}
		if i == 0 || e.Seen.First.Before(out.FirstSeen) {
			out.FirstSeen = e.Seen.First
		}
		if e.Seen.Last.After(out.LastSeen) {
			out.LastSeen = e.Seen.Last
		}
		out.Requests += int(e.Seen.Count)
		out.Sources = max(out.Sources, e.Seen.Sources)

		for _, f := range e.Fields {
			if !f.Seen.Confirmed {
				continue
			}
			ref := rules.FieldRef{In: ruleLocation(f.Location), Name: f.Name}
			if f.Location == appmap.InPath {
				// The map names these after their position, counted from 1.
				n, err := strconv.Atoi(f.Name)
				if err != nil || n < 1 || n >= len(template) {
					continue
				}
				ref.Name, _, _ = cutPlaceholder(template[n])
			}
			next := ruleField(ref, f)
			if fields[ref] == nil {
				fields[ref] = &next
				order = append(order, ref)
			} else {
				widen(fields[ref], next)
			}
		}
	}
	for _, ref := range order {
		out.Fields = append(out.Fields, *fields[ref])
	}
	for _, e := range group {
		for mediaType, ev := range e.Behaviour.RequestTypes {
			ref := rules.FieldRef{In: rules.InBody, Name: opaqueBody(mediaType).Name}
			if ev.Confirmed && !appmap.HasFields(mediaType) && fields[ref] == nil {
				fields[ref] = &rules.MapField{FieldRef: ref, FirstSeen: ev.First, Sources: ev.Sources}
				out.Fields = append(out.Fields, *fields[ref])
			}
		}
	}
	return out
}

// ruleTemplate gives each placeholder a name of its own, since rules refer to
// path fields by name. The first element is empty, for the leading slash.
func ruleTemplate(group []*appmap.Endpoint) []string {
	segs := strings.Split(group[0].Path, "/")
	used := map[string]int{}
	for i, seg := range segs {
		name, suffix, ok := cutPlaceholder(seg)
		if !ok {
			continue
		}
		for _, other := range group[1:] {
			if n, _, _ := cutPlaceholder(strings.Split(other.Path, "/")[i]); n != name {
				name = "value"
			}
		}
		used[name]++
		if n := used[name]; n > 1 {
			name += strconv.Itoa(n)
		}
		segs[i] = "{" + name + "}" + suffix
	}
	return segs
}

func ruleField(ref rules.FieldRef, f *appmap.Field) rules.MapField {
	out := rules.MapField{FieldRef: ref, FirstSeen: f.Seen.First, Sources: f.Seen.Sources}
	numeric, content := true, false
	for _, k := range f.ConfirmedKinds() {
		if t := ruleType(k); !slices.Contains(out.Types, t) {
			out.Types = append(out.Types, t)
		}
		if k != appmap.KindEmpty && k != appmap.KindNull {
			content = true
			numeric = numeric && (k == appmap.KindInteger || k == appmap.KindDecimal)
		}
	}
	if !content {
		// It has only been empty so far, which says nothing about what it is for.
		out.Types = nil
		return out
	}
	if numeric && f.Lowest.Confirmed && f.Highest.Confirmed {
		low, high := f.Lowest.Value, f.Highest.Value
		out.Min, out.Max = &low, &high
	}
	if !numeric && f.MaxLength.Confirmed {
		length := int(f.MaxLength.Value)
		out.MaxLength = &length
	}
	return out
}

// widen makes f allow everything that other does.
func widen(f *rules.MapField, other rules.MapField) {
	if len(f.Types) == 0 || len(other.Types) == 0 {
		f.Types = nil
	}
	for _, t := range other.Types {
		if f.Types != nil && !slices.Contains(f.Types, t) {
			f.Types = append(f.Types, t)
		}
	}
	f.Min = wider(f.Min, other.Min, func(a, b float64) bool { return b < a })
	f.Max = wider(f.Max, other.Max, func(a, b float64) bool { return b > a })
	f.MaxLength = wider(f.MaxLength, other.MaxLength, func(a, b int) bool { return b > a })
	if other.FirstSeen.Before(f.FirstSeen) {
		f.FirstSeen = other.FirstSeen
	}
	f.Sources = max(f.Sources, other.Sources)
}

// wider returns the more allowing of two limits, where nil is no limit.
func wider[T any](a, b *T, further func(a, b T) bool) *T {
	if a == nil || b == nil {
		return nil
	}
	if further(*a, *b) {
		return b
	}
	return a
}

// EachExample implements rules.ExampleSource.
func (s ruleSource) EachExample(ctx context.Context, app string, fn func(rules.Example) error) error {
	l, err := s.learner(app)
	if err != nil {
		return err
	}
	for _, ex := range l.Examples("", "") {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fn(ruleExample(ex)); err != nil {
			return err
		}
	}
	return nil
}

func ruleExample(ex appmap.Example) rules.Example {
	req := rules.Request{Method: ex.Method}
	template := strings.Split(strings.Trim(ex.Path, "/"), "/")
	for _, seg := range template {
		v := rules.Value{Text: seg}
		if _, suffix, ok := cutPlaceholder(seg); ok && suffix == "" {
			v = rules.Value{Masked: true} // unless its value is among the inputs
		}
		req.Path = append(req.Path, v)
	}
	for _, in := range ex.Inputs {
		if in.Name == appmap.UnconfirmedField {
			req.Incomplete = true
			continue
		}
		v := ruleValue(in.Kind, in.Value)
		if in.Masked {
			v = rules.Value{Masked: true}
		}
		if in.Location == appmap.InPath {
			if n, err := strconv.Atoi(in.Name); err == nil && n >= 1 && n <= len(req.Path) {
				req.Path[n-1] = v
			}
			continue
		}
		req.Fields = append(req.Fields, rules.FieldValue{In: ruleLocation(in.Location), Name: in.Name, Value: v})
	}
	switch {
	case ex.MediaType == appmap.UnconfirmedField:
		req.Incomplete = true
	case ex.MediaType != "" && !appmap.HasFields(ex.MediaType):
		req.Fields = append(req.Fields, opaqueBody(ex.MediaType))
	}
	return rules.Example{ID: ex.ID, Time: ex.Time, Source: ex.Source, Request: req}
}

// Findings implements rules.FindingSource.
func (s ruleSource) Findings(_ context.Context, app string) ([]rules.Finding, error) {
	l, err := s.learner(app)
	if err != nil {
		return nil, err
	}
	var out []rules.Finding
	for _, e := range l.Snapshot().Endpoints {
		if e.Scan == nil || strings.Contains(e.Scan.Path, "{") {
			continue
		}
		sensitive := false
		switch e.Scan.Label {
		case findingLabel(scanner.KindAdmin), findingLabel(scanner.KindExposed), findingLabel(scanner.KindListing):
			sensitive = true
		}
		out = append(out, rules.Finding{
			Path:      e.Scan.Path,
			Reason:    describeFinding(e.Scan),
			Sensitive: sensitive,
			FoundAt:   e.Scan.FoundAt,
		})
	}
	return out, nil
}

// findingLabel says why an address that the scanner found matters. It is empty
// for ordinary pages.
func findingLabel(k scanner.Kind) string {
	switch k {
	case scanner.KindAdmin:
		return "admin page"
	case scanner.KindExposed:
		return "exposed file"
	case scanner.KindListing:
		return "open file listing"
	case scanner.KindLogin:
		return "login page"
	case scanner.KindAPI:
		return "API"
	}
	return ""
}

func describeFinding(f *appmap.Finding) string {
	what := f.Label
	if what == "" {
		what = "page"
	}
	reason := fmt.Sprintf("the scanner found this %s, which answered with status %d", what, f.Status)
	if what == findingLabel(scanner.KindListing) {
		reason += "; restricting it also restricts every file below it"
	}
	return reason
}
