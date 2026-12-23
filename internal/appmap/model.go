// Package appmap learns how a protected app behaves from the traffic that
// passes through the WAF, and keeps the result as a map a person can read:
// which addresses exist, which fields they take and how they respond.
//
// One Learner serves one app. The rule engine and the admin API read the map
// through Learner.Snapshot, and the scanner writes to it through
// Learner.RecordFinding.
//
// Nothing a single visitor sent can shape the map alone. Every learned fact
// carries Evidence, and only becomes confirmed once enough independent sources
// have shown it. Consumers that enforce something must only use confirmed facts.
package appmap

import (
	"math/bits"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Map is what is known about one app at one moment.
type Map struct {
	App       string      `json:"app"`
	UpdatedAt time.Time   `json:"updatedAt"`
	Endpoints []*Endpoint `json:"endpoints"`
	// Skipped counts requests that were deliberately not learned from, by reason.
	Skipped map[string]int64 `json:"skipped,omitempty"`
}

// Endpoint returns the endpoint with the given method and path template, or nil.
func (m *Map) Endpoint(method, path string) *Endpoint {
	for _, e := range m.Endpoints {
		if e.Method == method && e.Path == path {
			return e
		}
	}
	return nil
}

// FixedPage reports whether path is on the map under an address of its own, and
// not as one of many, such as /users/{id}.
func (m *Map) FixedPage(path string) bool {
	r, err := http.NewRequest(http.MethodGet, path, nil)
	if err != nil {
		return false
	}
	req := ReadRequest(r, 0)
	mt := m.Matcher()
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if e := mt.find(method, req.template); e != nil {
			return !slices.ContainsFunc(splitTemplate(e.Path), func(seg string) bool {
				return isPlaceholder(seg) && !strings.HasPrefix(seg, filePlaceholder)
			})
		}
	}
	return false
}

// State says how far the learning of an endpoint has come.
type State string

const (
	// StateScanned: found by the scanner, never confirmed by visitors.
	StateScanned State = "scanned"
	// StateLearning: seen in traffic, but not by enough visitors yet.
	StateLearning State = "learning"
	// StateLearned: enough evidence to base rules on.
	StateLearned State = "learned"
	// StateRelearning: was known, but the app changed. Rules that build on
	// this endpoint should only log until it is learned again.
	StateRelearning State = "relearning"
)

// Endpoint is one method on one address. HEAD requests are counted as GET.
type Endpoint struct {
	Method string `json:"method"`
	// Path is a template such as /users/{id}/orders. The placeholders are
	// {id}, {uuid}, {date}, {email}, {token}, {text}, {name} and {file}.
	Path  string `json:"path"`
	State State  `json:"state"`

	// LearningSince is when the current learning started: when the endpoint was
	// first seen, or when it last changed in an app update. Everything below
	// except Scan describes only traffic after that.
	LearningSince time.Time `json:"learningSince,omitzero"`
	// Seen covers accepted requests, those the app answered below 400. It is
	// empty for an endpoint that only the scanner knows.
	Seen Evidence `json:"seen"`
	// Scan is set when the scanner has found this address.
	Scan *Finding `json:"scan,omitempty"`

	Fields    []*Field  `json:"fields,omitempty"`
	Behaviour Behaviour `json:"behaviour"`
}

// Field returns the field at the given location, or nil.
func (e *Endpoint) Field(loc Location, name string) *Field {
	for _, f := range e.Fields {
		if f.Location == loc && f.Name == name {
			return f
		}
	}
	return nil
}

// Behaviour is how an endpoint is called and how it answers.
type Behaviour struct {
	// Statuses counts every answer, also the rejected requests.
	Statuses map[int]int64 `json:"statuses,omitempty"`
	// RequestTypes and ResponseTypes are media types without parameters.
	RequestTypes  map[string]*Evidence `json:"requestTypes,omitempty"`
	ResponseTypes map[string]int64     `json:"responseTypes,omitempty"`
	// Redirects holds path templates, or a bare host for other sites.
	Redirects map[string]*Evidence `json:"redirects,omitempty"`
	// Credentials counts accepted requests by "none", "cookie", "basic",
	// "bearer" or "other".
	Credentials map[string]int64 `json:"credentials,omitempty"`
	// MaxBody is the largest request body in bytes, rounded up.
	MaxBody Limit `json:"maxBody"`
	// AvgMillis is the average time the app took to answer.
	AvgMillis float64 `json:"avgMillis,omitempty"`
}

// Location is the part of the request a field sits in.
type Location string

const (
	// InPath fields are named after their segment, counted from 1: in
	// /users/{id} the field is named "2".
	InPath   Location = "path"
	InQuery  Location = "query"
	InForm   Location = "form"
	InCookie Location = "cookie"
	// InJSON fields are named by their place: items[].price. A top-level value
	// that is not an object is named "$".
	InJSON Location = "json"
)

// Field is one input that an endpoint takes.
type Field struct {
	Location Location `json:"location"`
	Name     string   `json:"name"`
	// Seen counts requests that had the field, so Seen.Count compared with the
	// Seen.Count of the endpoint tells how often it is sent.
	Seen Evidence `json:"seen"`
	// Sensitive fields never have their values stored. Once set it stays.
	Sensitive bool `json:"sensitive,omitempty"`
	// Repeated is set when one request has carried several values.
	Repeated bool               `json:"repeated,omitempty"`
	Kinds    map[Kind]*Evidence `json:"kinds,omitempty"`
	// MaxLength is the longest value in bytes, rounded up.
	MaxLength Limit `json:"maxLength"`
	// Lowest and Highest are the range of numbers. Not kept for sensitive
	// fields.
	Lowest  Limit `json:"lowest"`
	Highest Limit `json:"highest"`
	// Values are real values from traffic. Values that look sensitive are
	// never among them.
	Values []*Value `json:"values,omitempty"`
	// ValuesPartial is set when Values are only examples. When it is false,
	// Values lists everything that has been seen, as for a dropdown.
	ValuesPartial bool `json:"valuesPartial,omitempty"`
}

// SteadyFor is how many values have come since the limits last moved, or 0 if
// that is less than half of all values. Limits still move often while random or
// growing values are being learned, and say little about what comes next.
func (f *Field) SteadyFor() int64 {
	steady := f.MaxLength.Steady
	if f.Lowest.Confirmed && f.Highest.Confirmed {
		steady = min(steady, f.Lowest.Steady, f.Highest.Steady)
	}
	if 2*steady < f.Seen.Count {
		return 0
	}
	return steady
}

// ConfirmedKinds returns the kinds of value that enough sources have sent.
func (f *Field) ConfirmedKinds() []Kind {
	var ks []Kind
	for k, ev := range f.Kinds {
		if ev.Confirmed {
			ks = append(ks, k)
		}
	}
	slices.Sort(ks)
	return ks
}

// Value is one real value of a field.
type Value struct {
	Value string   `json:"value"`
	Seen  Evidence `json:"seen"`
}

// Kind is what a value looks like.
type Kind string

const (
	KindEmpty   Kind = "empty"
	KindNull    Kind = "null"
	KindBool    Kind = "bool"
	KindInteger Kind = "integer"
	KindDecimal Kind = "decimal"
	KindUUID    Kind = "uuid"
	KindDate    Kind = "date"
	KindTime    Kind = "datetime"
	KindEmail   Kind = "email"
	KindURL     Kind = "url"
	KindToken   Kind = "token"
	KindWord    Kind = "word" // letters, digits, dash and underscore only
	KindText    Kind = "text"
	KindFile    Kind = "file"
)

// Evidence is how well a fact is supported by traffic.
type Evidence struct {
	Count int64 `json:"count"`
	// Sources is the number of independent sources. Counting stops at
	// maxSources for endpoints and fields, and when confirmed for other facts,
	// so read it as "at least".
	Sources int       `json:"sources"`
	First   time.Time `json:"first,omitzero"`
	Last    time.Time `json:"last,omitzero"`
	// Confirmed is set once enough independent sources have shown the fact.
	Confirmed   bool      `json:"confirmed,omitempty"`
	ConfirmedAt time.Time `json:"confirmedAt,omitzero"`
	// Hashes identifies the sources while they are being counted. They are
	// salted, and left out of snapshots.
	Hashes []uint64 `json:"hashes,omitempty"`
}

// Limit is the outermost value that enough independent sources have reached.
// A single visitor who goes further does not move it.
type Limit struct {
	Value     float64 `json:"value"`
	Confirmed bool    `json:"confirmed,omitempty"`
	// Steady counts the values that have come since Value last moved.
	Steady int64 `json:"steady,omitempty"`
	// Reached holds how far the outermost sources went. Left out of snapshots.
	Reached []Reach `json:"reached,omitempty"`
}

// Reach is how far one source went.
type Reach struct {
	Source uint64  `json:"source"`
	Value  float64 `json:"value"`
}

// Finding is an address that the scanner found by asking the app, as opposed
// to one that visitors use.
type Finding struct {
	Method string `json:"method"`
	// Path is the address that was requested, without query.
	Path        string    `json:"path"`
	Status      int       `json:"status"`
	ContentType string    `json:"contentType,omitempty"`
	Title       string    `json:"title,omitempty"`
	FoundAt     time.Time `json:"foundAt"`
	// Label says why the address matters, such as "admin page".
	Label string `json:"label,omitempty"`
}

// maxSources is where the counting of sources stops.
const maxSources = 32

// roundSize rounds up to 0 or a power of two. Sizes are stored rounded, so that
// the exact length of a secret is never kept and limits get some headroom.
func roundSize(n int) int {
	if n <= 1 {
		return max(n, 0)
	}
	return 1 << bits.Len(uint(n-1))
}

// add records one observation. need is the number of sources that confirms the
// fact, and track is how many sources to count before stopping.
func (ev *Evidence) add(source uint64, now time.Time, need, track int) {
	ev.Count++
	if ev.First.IsZero() {
		ev.First = now
	}
	ev.Last = now
	ev.addSources([]uint64{source}, need, track)
}

func (ev *Evidence) addSources(hashes []uint64, need, track int) {
	if ev.Sources > len(ev.Hashes) {
		return // counting has stopped
	}
	for _, h := range hashes {
		if len(ev.Hashes) < track && !slices.Contains(ev.Hashes, h) {
			ev.Hashes = append(ev.Hashes, h)
		}
	}
	ev.Sources = len(ev.Hashes)
	if !ev.Confirmed && ev.Sources >= need {
		ev.Confirmed, ev.ConfirmedAt = true, ev.Last
	}
	if ev.Sources >= track {
		ev.Hashes = nil
	}
}

// patience is how long something must have been going on to be confirmed by few
// sources although the endpoint has many. It lets rare but real use be learned.
const patience = 7 * 24 * time.Hour

func (ev *Evidence) confirmInTime(few int) {
	if !ev.Confirmed && ev.Sources >= few && ev.Last.Sub(ev.First) >= patience {
		ev.Confirmed, ev.ConfirmedAt = true, ev.Last
	}
}

func (ev *Evidence) merge(o Evidence, need, track int) {
	ev.Count += o.Count
	if ev.First.IsZero() || (!o.First.IsZero() && o.First.Before(ev.First)) {
		ev.First = o.First
	}
	if o.Last.After(ev.Last) {
		ev.Last = o.Last
	}
	if o.Confirmed && (!ev.Confirmed || o.ConfirmedAt.Before(ev.ConfirmedAt)) {
		ev.Confirmed, ev.ConfirmedAt = true, o.ConfirmedAt
	}
	if o.Sources > len(o.Hashes) && o.Sources >= ev.Sources {
		ev.Sources, ev.Hashes = o.Sources, nil
		return
	}
	ev.addSources(o.Hashes, need, track)
}

// raise records that a source reached v, for an upper limit.
func (l *Limit) raise(source uint64, v float64, need int) {
	l.add(source, v, need, func(a, b float64) bool { return a > b })
}

// lower records that a source reached v, for a lower limit.
func (l *Limit) lower(source uint64, v float64, need int) {
	l.add(source, v, need, func(a, b float64) bool { return a < b })
}

func (l *Limit) add(source uint64, v float64, need int, further func(a, b float64) bool) {
	l.Steady++
	i := slices.IndexFunc(l.Reached, func(r Reach) bool { return r.Source == source })
	switch {
	case i < 0:
		l.Reached = append(l.Reached, Reach{source, v})
	case further(v, l.Reached[i].Value):
		l.Reached[i].Value = v
	default:
		return
	}
	slices.SortStableFunc(l.Reached, func(a, b Reach) int {
		if further(a.Value, b.Value) {
			return -1
		}
		if further(b.Value, a.Value) {
			return 1
		}
		return 0
	})
	if len(l.Reached) >= need {
		l.Reached = l.Reached[:need]
		if v := l.Reached[need-1].Value; !l.Confirmed || v != l.Value {
			l.Value, l.Confirmed, l.Steady = v, true, 0
		}
	}
}
