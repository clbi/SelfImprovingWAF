package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/adminapi"
	"github.com/clbi/SelfImprovingWAF/internal/appmap"
	"github.com/clbi/SelfImprovingWAF/internal/rules"
	"github.com/clbi/SelfImprovingWAF/internal/scanner"
)

// shortID gives something that has no ID of its own a stable one.
func shortID(prefix string, parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return prefix + hex.EncodeToString(sum[:8])
}

// adminMaps shows the maps and the examples in the admin API.
type adminMaps struct{ rt *runtime }

func (a adminMaps) learner(app string) (*appmap.Learner, error) {
	return ruleSource{a.rt.maps}.learner(app)
}

func (a adminMaps) Map(_ context.Context, app string) (adminapi.AppMap, error) {
	l, err := a.learner(app)
	if err != nil {
		return adminapi.AppMap{}, err
	}
	m := l.Snapshot()
	out := adminapi.AppMap{App: app, UpdatedAt: m.UpdatedAt}
	for _, e := range m.Endpoints {
		// What is not confirmed can be anything a visitor happened to send.
		if !e.Seen.Confirmed && e.State != appmap.StateRelearning && e.Scan == nil {
			continue
		}
		out.Endpoints = append(out.Endpoints, adminEndpoint(e))
	}
	return out, nil
}

func adminEndpoint(e *appmap.Endpoint) adminapi.Endpoint {
	out := adminapi.Endpoint{
		Method: e.Method, Path: e.Path, Requests: e.Seen.Count, Sources: e.Seen.Sources,
		FirstSeen: e.Seen.First, LastSeen: e.Seen.Last,
		Statuses: slices.Sorted(maps.Keys(e.Behaviour.Statuses)),
	}
	for _, f := range e.Fields {
		if !f.Seen.Confirmed {
			continue
		}
		var kinds []string
		for _, k := range f.ConfirmedKinds() {
			kinds = append(kinds, string(k))
		}
		field := adminapi.Field{
			In: string(f.Location), Name: f.Name, Type: strings.Join(kinds, ", "),
			Required: f.Seen.Count >= e.Seen.Count, Sensitive: f.Sensitive, Sources: f.Seen.Sources,
		}
		if f.Lowest.Confirmed {
			field.Min = &f.Lowest.Value
		}
		if f.Highest.Confirmed {
			field.Max = &f.Highest.Value
		}
		if f.MaxLength.Confirmed {
			length := int(f.MaxLength.Value)
			field.MaxLength = &length
		}
		out.Fields = append(out.Fields, field)
	}
	return out
}

func (a adminMaps) WriteMarkdown(_ context.Context, app string, w io.Writer) error {
	l, err := a.learner(app)
	if err != nil {
		return err
	}
	return l.Snapshot().WriteMarkdown(w)
}

func (a adminMaps) Changes(_ context.Context, app string, since time.Time) ([]adminapi.MapChange, error) {
	l, err := a.learner(app)
	if err != nil {
		return nil, err
	}
	var out []adminapi.MapChange
	for _, c := range l.Snapshot().Changes(since) {
		endpoint := c.Method + " " + c.Path
		description := string(c.Kind)
		if c.Field != "" {
			description = fmt.Sprintf("%s: %s in %s", c.Kind, c.Field, c.Location)
		}
		out = append(out, adminapi.MapChange{
			ID:   shortID("c_", c.Time.Format(time.RFC3339Nano), endpoint, description),
			Time: c.Time, Endpoint: endpoint, Kind: string(c.Kind), Description: description,
		})
	}
	return out, nil
}

// splitEndpoint reads an endpoint such as "GET /orders/{id}". The admin API
// has already checked its form.
func splitEndpoint(s string) (method, path string) {
	method, path, _ = strings.Cut(s, " ")
	return method, path
}

func (a adminMaps) Examples(_ context.Context, app, endpoint string) ([]adminapi.Example, error) {
	l, err := a.learner(app)
	if err != nil {
		return nil, err
	}
	var out []adminapi.Example
	m := l.Snapshot()
	for _, ex := range l.Examples(splitEndpoint(endpoint)) {
		// As on disk, names that few visitors have used are left out, since
		// they can be anything a visitor happened to send.
		e := m.Endpoint(ex.Method, ex.Path)
		if e == nil || !e.Seen.Confirmed && e.Scan == nil {
			ex.Path = appmap.UnconfirmedField
		}
		example := adminapi.Example{ID: ex.ID, Time: ex.Time, Endpoint: ex.Method + " " + ex.Path, Status: ex.Status}
		for _, in := range ex.Inputs {
			if e == nil || !confirmedField(e, in) {
				in.Name, in.Value, in.Masked = appmap.UnconfirmedField, "", true
			}
			example.Fields = append(example.Fields, adminapi.ExampleField{
				In: string(in.Location), Name: in.Name, Value: in.Value, Masked: in.Masked,
			})
		}
		out = append(out, example)
	}
	return out, nil
}

func confirmedField(e *appmap.Endpoint, in appmap.ExampleInput) bool {
	f := e.Field(in.Location, in.Name)
	return f != nil && f.Seen.Confirmed
}

func (a adminMaps) DeleteExamples(_ context.Context, app, endpoint string) (int, error) {
	l, err := a.learner(app)
	if err != nil {
		return 0, err
	}
	return l.DeleteExamples(splitEndpoint(endpoint))
}

// adminScanner shows findings and starts scans in the admin API.
type adminScanner struct {
	rt      *runtime
	manager *scanner.Manager
}

func (a adminScanner) Findings(_ context.Context, app string) ([]adminapi.Finding, error) {
	l, err := adminMaps{a.rt}.learner(app)
	if err != nil {
		return nil, err
	}
	var out []adminapi.Finding
	for _, e := range l.Snapshot().Endpoints {
		if e.Scan == nil {
			continue
		}
		endpoint := e.Scan.Method + " " + e.Scan.Path
		out = append(out, adminapi.Finding{
			ID: shortID("f_", endpoint), Time: e.Scan.FoundAt, Kind: cmp.Or(e.Scan.Label, "page"),
			Endpoint: endpoint, Status: e.Scan.Status, Description: describeFinding(e.Scan),
		})
	}
	return out, nil
}

func (a adminScanner) StartScan(ctx context.Context, app string) error {
	return scanError(a.manager.StartScan(ctx, app))
}

func (a adminScanner) AppUpdated(app string) error {
	return scanError(a.manager.AppUpdated(app))
}

func scanError(err error) error {
	switch {
	case errors.Is(err, scanner.ErrScanRunning):
		return adminapi.ErrScanRunning
	case errors.Is(err, scanner.ErrNotScanned):
		return adminapi.ErrNotScanned
	}
	return err
}

// adminRules shows rules and notifications in the admin API, and passes on what
// a person decides.
type adminRules struct{ rt *runtime }

func (a adminRules) Rules(_ context.Context, app string) ([]adminapi.Rule, error) {
	list, err := a.rt.rules.Rules(app)
	if err != nil {
		return nil, adminError(err)
	}
	out := make([]adminapi.Rule, len(list))
	for i, r := range list {
		out[i] = adminRule(r)
	}
	return out, nil
}

func (a adminRules) Replay(ctx context.Context, app, id string) (adminapi.ReplayReport, error) {
	r, err := a.rt.rules.Replay(ctx, app, id)
	if err != nil {
		return adminapi.ReplayReport{}, adminError(err)
	}
	return adminapi.ReplayReport{
		From: r.From, To: r.To, Evaluated: r.Evaluated, WouldBlock: r.WouldBlock,
		Undetermined: r.Undetermined, Sources: r.Sources, Examples: r.Examples,
	}, nil
}

func (a adminRules) Approve(_ context.Context, app, id string, version int64, by adminapi.Decider) (adminapi.Rule, error) {
	r, err := a.rt.rules.Approve(app, id, int(version), rules.Decider(by))
	return adminRule(r), adminError(err)
}

func (a adminRules) Reject(_ context.Context, app, id string, version int64, by adminapi.Decider) (adminapi.Rule, error) {
	r, err := a.rt.rules.Reject(app, id, int(version), rules.Decider(by))
	return adminRule(r), adminError(err)
}

func (a adminRules) Retire(_ context.Context, app, id string, version int64, by adminapi.Decider) (adminapi.Rule, error) {
	r, err := a.rt.rules.Retire(app, id, int(version), rules.Decider(by))
	return adminRule(r), adminError(err)
}

func (a adminRules) ApproveAll(_ context.Context, app string, choices []adminapi.RuleChoice, by adminapi.Decider) ([]adminapi.RuleOutcome, error) {
	return decideAll(app, choices, by, a.rt.rules.ApproveAll)
}

func (a adminRules) RejectAll(_ context.Context, app string, choices []adminapi.RuleChoice, by adminapi.Decider) ([]adminapi.RuleOutcome, error) {
	return decideAll(app, choices, by, a.rt.rules.RejectAll)
}

func decideAll(app string, choices []adminapi.RuleChoice, by adminapi.Decider, decide func(string, []rules.Choice, rules.Decider) ([]rules.Outcome, error)) ([]adminapi.RuleOutcome, error) {
	list := make([]rules.Choice, len(choices))
	for i, c := range choices {
		list[i] = rules.Choice{ID: c.ID, Version: int(c.Version)}
	}
	outcomes, err := decide(app, list, rules.Decider(by))
	if err != nil {
		return nil, adminError(err)
	}
	out := make([]adminapi.RuleOutcome, len(outcomes))
	for i, o := range outcomes {
		if out[i].Err = adminError(o.Err); o.Err == nil {
			out[i].Rule = adminRule(o.Rule)
		}
	}
	return out, nil
}

func (a adminRules) EndpointsChanged(_ context.Context, app string, endpoints []string) error {
	var changes []rules.AppChange
	for _, e := range endpoints {
		method, path := splitEndpoint(e)
		changes = append(changes, rules.AppChange{Endpoint: rules.Endpoint{Method: method, Path: path}})
	}
	return a.rt.appUpdated(app, rules.UpdateFromDeploy, changes)
}

func (a adminRules) Notifications(context.Context) ([]adminapi.Notification, error) {
	var out []adminapi.Notification
	for _, n := range a.rt.rules.Notifications() {
		out = append(out, adminapi.Notification{
			ID: n.ID, Time: n.Time, App: n.App, Kind: string(n.Kind),
			Target: strings.Join(n.Rules, ", "), Message: n.Message,
		})
	}
	return out, nil
}

func adminRule(r rules.Rule) adminapi.Rule {
	out := adminapi.Rule{
		ID: r.ID, Version: int64(r.Version), Kind: string(r.Kind), State: string(r.State),
		Endpoint: r.Endpoint.String(), Condition: conditionText(r.Condition), Explanation: r.Explanation,
		Evidence: adminapi.Evidence{
			Requests: int64(r.Evidence.Requests), Sources: r.Evidence.Sources,
			FirstSeen: r.Evidence.Since, LastSeen: r.Evidence.LastSeen,
		},
	}
	if r.Kind == rules.KindAccess {
		out.Evidence.Finding = shortID("f_", "GET "+r.Endpoint.Path)
	}
	if r.Field != nil {
		out.Field = &adminapi.RuleField{In: r.Field.In, Name: r.Field.Name}
	}
	if r.Trial != nil {
		out.Trial = &adminapi.Trial{Since: r.Trial.Since, Requests: r.Trial.Requests, WouldBlock: r.Trial.Hits, Undetermined: r.Trial.Undetermined}
	}
	if p := r.Pending; p != nil {
		out.Pending = &adminapi.PendingChange{Remove: p.Remove, Loosens: p.Loosens, Explanation: p.Explanation}
		if !p.Remove {
			out.Pending.Condition = conditionText(p.Condition)
		}
	}
	for _, h := range r.History {
		out.History = append(out.History, adminapi.RuleEvent{
			Time: h.Time, Version: int64(h.Version), State: h.Action, By: h.By, Decider: adminapi.Decider(h.Decider),
			Reason: "by " + h.By + ": " + h.Explanation,
		})
	}
	return out
}

func conditionText(c rules.Condition) string {
	data, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	return string(data)
}

func adminError(err error) error {
	switch {
	case errors.Is(err, rules.ErrNotFound):
		return adminapi.ErrNotFound
	case errors.Is(err, rules.ErrOutdated):
		return adminapi.ErrRuleChanged
	case errors.Is(err, rules.ErrState):
		return adminapi.ErrRuleState
	}
	return err
}
