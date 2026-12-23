package appmap

import (
	"cmp"
	"slices"
	"time"
)

// Change is something that became known about the app at a certain time.
type Change struct {
	Time   time.Time  `json:"time"`
	Kind   ChangeKind `json:"kind"`
	Method string     `json:"method"`
	Path   string     `json:"path"`
	// Location and Field are set for ChangeField.
	Location Location `json:"location,omitempty"`
	Field    string   `json:"field,omitempty"`
}

// ChangeKind is what a Change is about.
type ChangeKind string

const (
	// ChangeEndpoint and ChangeField: enough sources have now used it.
	ChangeEndpoint ChangeKind = "endpoint confirmed"
	ChangeField    ChangeKind = "field confirmed"
	// ChangeFinding: the scanner found the address.
	ChangeFinding ChangeKind = "found by scanner"
	// ChangeRelearning: the app was updated and learning started over.
	ChangeRelearning ChangeKind = "relearning"
)

// Changes returns what has happened after since, oldest first. It is worked out
// from the map as it is now, so what is no longer on the map is not included.
func (m *Map) Changes(since time.Time) []Change {
	var out []Change
	add := func(t time.Time, c Change) {
		if t.After(since) {
			c.Time = t
			out = append(out, c)
		}
	}
	for _, e := range m.Endpoints {
		c := Change{Method: e.Method, Path: e.Path}
		if e.Scan != nil {
			c.Kind = ChangeFinding
			add(e.Scan.FoundAt, c)
		}
		if e.State == StateRelearning {
			c.Kind = ChangeRelearning
			add(e.LearningSince, c)
		}
		if !e.Seen.Confirmed {
			continue
		}
		c.Kind = ChangeEndpoint
		add(e.Seen.ConfirmedAt, c)
		for _, f := range e.Fields {
			if f.Seen.Confirmed {
				add(f.Seen.ConfirmedAt, Change{Kind: ChangeField, Method: e.Method, Path: e.Path, Location: f.Location, Field: f.Name})
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Change) int { return cmp.Compare(a.Time.UnixNano(), b.Time.UnixNano()) })
	return out
}
