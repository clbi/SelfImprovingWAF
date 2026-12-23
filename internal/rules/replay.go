package rules

import (
	"context"
	"fmt"
	"time"
)

// Report is the outcome of a replay.
type Report struct {
	Rule    string    `json:"rule"`
	Version int       `json:"version"`
	RanAt   time.Time `json:"ran_at"`
	// From and To are the times of the oldest and newest example.
	From time.Time `json:"from,omitzero"`
	To   time.Time `json:"to,omitzero"`
	// Evaluated counts the examples the rule gave a clear answer on.
	// Undetermined ones, where a masked or missing value decides, come on top.
	Evaluated    int `json:"evaluated"`
	WouldBlock   int `json:"would_block"`
	Undetermined int `json:"undetermined"`
	// Sources counts the independent sources of the requests that would have
	// been blocked.
	Sources int `json:"sources"`
	// Examples refers to requests that would have been blocked, at most
	// maxReportExamples of them.
	Examples []string `json:"examples"`

	// against counts the sources of requests that were not clearly allowed.
	against int
}

const maxReportExamples = 100

// Replay tests a rule against the stored examples. If the rule has a pending
// change, that is what is tested.
func (e *Engine) Replay(ctx context.Context, app, id string) (Report, error) {
	if _, err := e.Mode(app); err != nil {
		return Report{}, err
	}
	for _, r := range e.store.list(app) {
		if r.ID != id {
			continue
		}
		if r.Pending != nil && r.Pending.Remove {
			return Report{}, ErrState
		}
		reports, err := e.replay(ctx, app, []Rule{r})
		if err != nil {
			return Report{}, err
		}
		return reports[0], nil
	}
	return Report{}, ErrNotFound
}

// replay tests several rules in one pass over the examples.
func (e *Engine) replay(ctx context.Context, app string, rules []Rule) ([]Report, error) {
	reports := make([]Report, len(rules))
	matchers := make([]*matcher, len(rules))
	sources := make([]map[string]bool, len(rules))
	against := make([]map[string]bool, len(rules))
	now := e.store.now()
	for i, r := range rules {
		cond := r.Condition
		if r.Pending != nil {
			cond = r.Pending.Condition
		}
		matchers[i] = newMatcher(r.Kind, r.Endpoint, r.field(), cond)
		reports[i] = Report{Rule: r.ID, Version: r.Version, RanAt: now, Examples: []string{}}
		sources[i], against[i] = make(map[string]bool), make(map[string]bool)
	}
	var from, to time.Time
	err := e.src.Examples.EachExample(ctx, app, func(x Example) error {
		if from.IsZero() || x.Time.Before(from) {
			from = x.Time
		}
		if x.Time.After(to) {
			to = x.Time
		}
		for i, m := range matchers {
			switch m.evaluate(&x.Request) {
			case Allowed:
				reports[i].Evaluated++
			case Undetermined:
				reports[i].Undetermined++
				against[i][x.Source] = true
			case Violates:
				reports[i].Evaluated++
				reports[i].WouldBlock++
				sources[i][x.Source], against[i][x.Source] = true, true
				if len(reports[i].Examples) < maxReportExamples {
					reports[i].Examples = append(reports[i].Examples, x.ID)
				}
			}
		}
		return ctx.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("rules: replay: %w", err)
	}
	for i := range reports {
		reports[i].From, reports[i].To = from, to
		reports[i].Sources, reports[i].against = len(sources[i]), len(against[i])
	}
	return reports, nil
}
