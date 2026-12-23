package rules

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrUnknownApp means that the app is not in the configuration.
	ErrUnknownApp = errors.New("rules: unknown app")
	// ErrNotFound means that the app has no such rule.
	ErrNotFound = errors.New("rules: no such rule")
	// ErrOutdated means that the rule has changed since the given version.
	ErrOutdated = errors.New("rules: the rule has changed")
	// ErrState means that the action makes no sense in the rule's state.
	ErrState = errors.New("rules: not possible in the rule's current state")
)

// NotificationKind is what a notification is about.
type NotificationKind string

const (
	NotifyPaused      NotificationKind = "rules_paused"
	NotifyStillPaused NotificationKind = "rules_still_paused"
	NotifyWaiting     NotificationKind = "rules_waiting"
)

// Notification tells a person about something to look at.
type Notification struct {
	ID      string           `json:"id"`
	Time    time.Time        `json:"time"`
	App     string           `json:"app"`
	Kind    NotificationKind `json:"kind"`
	Message string           `json:"message"`
	Rules   []string         `json:"rules"`
}

const maxNotifications = 1000

// autoCheckInterval limits how often proposals are replayed in auto mode,
// since a replay reads every stored example.
const autoCheckInterval = time.Hour

// Sources is where the engine gets its input.
type Sources struct {
	Parser   Parser
	Map      MapSource
	Examples ExampleSource
	Findings FindingSource
}

// Engine works on the rules in a Store according to one configuration.
type Engine struct {
	store *Store
	cfg   Config
	src   Sources
	log   *slog.Logger

	syncMu   sync.Mutex // one Sync at a time
	autoRuns map[string]time.Time

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// New returns an engine that enforces the rules in store. It does nothing in
// the background until Start is called.
func New(store *Store, cfg Config, src Sources, log *slog.Logger) (*Engine, error) {
	if src.Parser == nil || src.Map == nil || src.Examples == nil || src.Findings == nil {
		return nil, errors.New("rules: a source is missing")
	}
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Engine{
		store: store, cfg: cfg, src: src, log: log,
		autoRuns: make(map[string]time.Time), ctx: ctx, cancel: cancel,
	}, nil
}

// Start begins syncing in the background. During a reload, call it only when
// nothing can fail any more, so that a configuration that is not used never
// decides anything.
func (e *Engine) Start() {
	e.wg.Go(func() {
		ticker := time.NewTicker(e.cfg.Interval)
		defer ticker.Stop()
		for {
			for app := range e.cfg.Apps {
				if err := e.Sync(e.ctx, app); err != nil && e.ctx.Err() == nil {
					e.log.Error("rule sync failed", "app", app, "error", err)
				}
			}
			select {
			case <-e.ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})
}

// Close stops the background work and saves the counters. Requests in progress
// are not affected.
func (e *Engine) Close() error {
	e.cancel()
	e.wg.Wait()
	return e.update(func(*tx) error { return nil })
}

// Mode gives the approval mode of an app.
func (e *Engine) Mode(app string) (Mode, error) {
	cfg, ok := e.cfg.Apps[app]
	if !ok {
		return "", ErrUnknownApp
	}
	return cfg.Mode, nil
}

// Rules lists all rules of an app. The result must not be modified.
func (e *Engine) Rules(app string) ([]Rule, error) {
	if _, err := e.Mode(app); err != nil {
		return nil, err
	}
	return e.store.list(app), nil
}

// Notifications lists the notifications for the configured apps, oldest first.
func (e *Engine) Notifications() []Notification {
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	var out []Notification
	for _, n := range e.store.notes {
		if _, ok := e.cfg.Apps[n.App]; ok {
			out = append(out, n)
		}
	}
	return out
}

// update changes the store, and then tells what happened to each rule.
func (e *Engine) update(fn func(*tx) error) error {
	return e.store.update(fn, func(old, changed *entry) {
		if e.cfg.OnChange == nil {
			return
		}
		seen := 0
		if old != nil {
			seen = old.Version
		}
		for _, h := range changed.History {
			if h.Version > seen {
				e.cfg.OnChange(changed.App, changed.ID, h)
			}
		}
	})
}

// Choice is a rule and the version of it that a person has seen.
type Choice struct {
	ID      string
	Version int
}

// Outcome is what became of a Choice. Rule is only set if Err is nil.
type Outcome struct {
	Rule Rule
	Err  error
}

// decideAll applies a person's decision to each choice on its own, so that one
// outdated rule does not stop the others. All of them take effect together.
func (e *Engine) decideAll(app string, choices []Choice, by Decider, fn func(*entry, time.Time) error) ([]Outcome, error) {
	if _, err := e.Mode(app); err != nil {
		return nil, err
	}
	out := make([]Outcome, len(choices))
	err := e.update(func(t *tx) error {
		for i, c := range choices {
			r, err := t.get(app, c.ID)
			if err == nil && r.Version != c.Version {
				err = ErrOutdated
			}
			if err == nil {
				err = fn(r, t.now)
			}
			if err != nil {
				out[i].Err = err
				continue
			}
			// The decision is the line that fn has just added.
			r.History[len(r.History)-1].Decider = by
			t.put(r)
			out[i].Rule = r.snapshot()
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, o := range out {
		if o.Err == nil {
			last := o.Rule.History[len(o.Rule.History)-1]
			e.log.Info("rule decision", "app", app, "rule", o.Rule.ID, "action", last.Action, "version", o.Rule.Version,
				"client", by.Client, "claimed_actor", by.Actor)
		}
	}
	return out, nil
}

func (e *Engine) decide(app, id string, version int, by Decider, fn func(*entry, time.Time) error) (Rule, error) {
	out, err := e.decideAll(app, []Choice{{id, version}}, by, fn)
	if err != nil {
		return Rule{}, err
	}
	return out[0].Rule, out[0].Err
}

// Approve enforces a proposal, applies the pending change of an enforced rule,
// or puts a paused rule back into force.
func (e *Engine) Approve(app, id string, version int, by Decider) (Rule, error) {
	return e.decide(app, id, version, by, (*entry).approve)
}

// ApproveAll is Approve for several rules.
func (e *Engine) ApproveAll(app string, choices []Choice, by Decider) ([]Outcome, error) {
	return e.decideAll(app, choices, by, (*entry).approve)
}

// Reject turns down a proposal, or the pending change of an enforced rule. The
// rule itself then stays as it is.
func (e *Engine) Reject(app, id string, version int, by Decider) (Rule, error) {
	return e.decide(app, id, version, by, (*entry).reject)
}

// RejectAll is Reject for several rules.
func (e *Engine) RejectAll(app string, choices []Choice, by Decider) ([]Outcome, error) {
	return e.decideAll(app, choices, by, (*entry).reject)
}

// Retire stops enforcing a rule.
func (e *Engine) Retire(app, id string, version int, by Decider) (Rule, error) {
	return e.decide(app, id, version, by, (*entry).retire)
}

func (r *entry) approve(now time.Time) error {
	if r.State != StateProposed && r.State != StatePaused && r.Pending == nil {
		return ErrState
	}
	r.Declined, r.DeclinedRemoval = nil, false
	r.activate(now, ByPerson, "approved")
	return nil
}

func (r *entry) reject(now time.Time) error {
	switch {
	case r.Pending != nil:
		if r.Pending.Remove {
			r.DeclinedRemoval = true
		} else {
			r.Declined = &r.Pending.Condition
		}
		r.setPending(nil)
		r.log(now, ByPerson, "change rejected")
	case r.State == StateProposed:
		declined := r.Condition
		r.Declined = &declined
		r.ApprovalOnly = true
		r.setState(StateRejected, now)
		r.log(now, ByPerson, "rejected")
	default:
		return ErrState
	}
	return nil
}

func (r *entry) retire(now time.Time) error {
	if r.State != StateActive && r.State != StatePaused {
		return ErrState
	}
	// What the map suggests right now should not come straight back.
	declined := r.Condition
	if r.Pending != nil && !r.Pending.Remove {
		declined = r.Pending.Condition
	}
	r.Declined = &declined
	r.ApprovalOnly = true
	r.setPending(nil)
	r.setState(StateRetired, now)
	r.log(now, ByPerson, "retired")
	return nil
}

func (r *entry) setState(s State, now time.Time) {
	r.State = s
	r.Reminded = false
	r.Trial, r.trial = nil, nil
	if s == StateProposed || s == StatePaused {
		r.Trial, r.trial = &Trial{Since: now}, new(counter)
	}
}

func (r *entry) setPending(c *Change) {
	if r.State == StateActive {
		r.Reminded = false
	}
	r.Pending, r.change = c, nil
	if c != nil {
		r.change = new(counter)
	}
}

func (r *entry) setCondition(c Condition) {
	r.Condition = c
	r.Explanation = explain(r.Kind, r.Endpoint, r.field(), c)
}

// activate enforces the rule, with its pending change if there is one.
func (r *entry) activate(now time.Time, by, action string) {
	next := StateActive
	if r.Pending != nil {
		if r.Pending.Remove {
			next, action = StateRetired, "removal "+action
		} else {
			r.setCondition(r.Pending.Condition)
			action = "change " + action
		}
	}
	r.setPending(nil)
	r.setState(next, now)
	r.log(now, by, action)
}

// AppUpdated pauses the active learned rules for the endpoints that changed.
// Access rules stay in force, since pausing them would open what they protect.
func (e *Engine) AppUpdated(u Update) error {
	if _, err := e.Mode(u.App); err != nil {
		return err
	}
	if u.Source != UpdateFromScan && u.Source != UpdateFromDeploy {
		return fmt.Errorf("rules: updates cannot come from %q", u.Source)
	}
	var changed []Endpoint
	for _, c := range u.Changes {
		changed = append(changed, c.affected()...)
	}
	if len(changed) == 0 {
		return nil
	}
	var paused []string
	err := e.update(func(t *tx) error {
		at := u.Time
		if at.IsZero() || at.After(t.now) {
			at = t.now
		}
		for id, old := range t.rules {
			if old.App != u.App || !old.Kind.learned() || !at.After(old.UpdatedAt) || !affects(&old.Rule, changed) {
				continue
			}
			r := *old
			r.UpdatedAt = at
			switch r.State {
			case StateActive:
				// A pending change was based on how the app used to be.
				r.setPending(nil)
				r.setState(StatePaused, t.now)
				r.PausedAt = t.now
				r.log(t.now, ByWAF, "paused")
				paused = append(paused, id)
			case StateProposed:
				r.setState(StateProposed, t.now)
				r.log(t.now, ByWAF, "trial restarted")
			case StatePaused:
				r.setPending(nil)
				r.log(t.now, ByWAF, "still paused")
			}
			t.put(&r)
		}
		if len(paused) > 0 {
			slices.Sort(paused)
			t.notify(Notification{
				ID: "n_" + rand.Text(), Time: t.now, App: u.App, Kind: NotifyPaused, Rules: paused,
				Message: fmt.Sprintf("The app was updated. %d learned rules only log until the changed endpoints are relearned.", len(paused)),
			})
		}
		return nil
	})
	if err == nil && len(paused) > 0 {
		e.log.Warn("rules paused after an app update", "app", u.App, "source", string(u.Source), "rules", paused)
	}
	return err
}

// affects reports whether a rule is about any of the changed endpoints.
func affects(r *Rule, changed []Endpoint) bool {
	m := newMatcher(r.Kind, r.Endpoint, r.field(), r.Condition)
	return slices.ContainsFunc(changed, func(c Endpoint) bool {
		var path []Value
		for _, s := range strings.Split(strings.TrimPrefix(c.Path, "/"), "/") {
			path = append(path, Value{Text: s})
		}
		if r.Kind == KindUnknownPath {
			// New addresses are what this rule would wrongly block.
			return m.evaluateUnknownPath(&Request{Path: path}) == Violates
		}
		if len(m.path) == 0 {
			// A rule about the whole app is affected where its field is used.
			return slices.ContainsFunc(r.Evidence.Endpoints, func(e Endpoint) bool {
				return sameMethod(e.Method, c.Method) && parsePattern(e.Path).match(path, false) == yes
			})
		}
		return sameMethod(m.method, c.Method) && m.scope(path, false) == yes
	})
}

// sameMethod reports whether a change to changed concerns method. An empty
// method means every method.
func sameMethod(method, changed string) bool {
	return method == "" || changed == "" || changed == method ||
		(changed == http.MethodHead && method == http.MethodGet)
}

// Sync brings the rules of an app in line with its map and findings, and in
// auto mode activates the proposals that are ready.
func (e *Engine) Sync(ctx context.Context, app string) error {
	cfg, ok := e.cfg.Apps[app]
	if !ok {
		return ErrUnknownApp
	}
	e.syncMu.Lock()
	defer e.syncMu.Unlock()

	snap, err := e.src.Map.Snapshot(ctx, app)
	if err != nil {
		return fmt.Errorf("rules: read the map: %w", err)
	}
	candidates, err := fromMap(app, snap, cfg)
	if err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	// Learned rules do not have to wait for the scanner to work.
	findings, findingsErr := e.src.Findings.Findings(ctx, app)
	if findingsErr != nil {
		findingsErr = fmt.Errorf("rules: read the findings: %w", findingsErr)
	}
	for id, c := range fromFindings(app, findings, cfg) {
		candidates[id] = c
	}

	err = e.update(func(t *tx) error {
		for id, c := range candidates {
			r, err := t.get(app, id)
			if err != nil {
				if c.cond != nil && !c.growing {
					t.put(propose(app, id, c, t.now))
				}
				continue
			}
			r.reconcile(c, cfg, t.now)
			t.put(r)
		}
		for id, old := range t.rules {
			// A proposal that the map no longer gives is not worth deciding on.
			if old.App == app && old.State == StateProposed && old.Kind.learned() && candidates[id] == nil {
				r := *old
				r.withdraw(t.now)
				t.put(&r)
			}
		}
		remind(t, app, cfg)
		return nil
	})
	if err == nil && cfg.Mode == ModeAuto {
		err = e.activateReady(ctx, app, cfg)
	}
	return errors.Join(err, findingsErr)
}

func propose(app, id string, c *candidate, now time.Time) *entry {
	r := &entry{blocked: new(atomic.Int64)}
	r.Rule = Rule{ID: id, App: app, Kind: c.kind, Endpoint: c.endpoint, Evidence: c.evidence, CreatedAt: now}
	if c.field != (FieldRef{}) {
		field := c.field
		r.Field = &field
	}
	r.setCondition(*c.cond)
	r.setState(StateProposed, now)
	r.log(now, ByWAF, "proposed")
	return r
}

// reconcile compares the rule with what the map says now.
func (r *entry) reconcile(c *candidate, cfg AppConfig, now time.Time) {
	if c.growing && !c.settles(r.Condition) {
		// Wait for the limits to settle before suggesting anything new.
		if r.State == StateProposed {
			r.withdraw(now)
		}
		return
	}
	r.Evidence = c.evidence
	switch r.State {
	case StateProposed:
		switch {
		case c.cond == nil:
			r.withdraw(now)
		case !c.settles(r.Condition):
			r.setCondition(*c.cond)
			r.setState(StateProposed, now)
			r.log(now, ByWAF, "proposal changed")
		}
	case StateRejected, StateRetired:
		if c.cond != nil && (r.Declined == nil || !c.settles(*r.Declined)) {
			r.setCondition(*c.cond)
			r.setState(StateProposed, now)
			r.log(now, ByWAF, "proposed again")
		}
	case StateActive:
		r.reconcilePending(c, now)
	case StatePaused:
		if !relearned(c.evidence, r.UpdatedAt, cfg, now) {
			return
		}
		r.reconcilePending(c, now)
		// The old condition still holds if everything seen since the update
		// fits within it. Unknown paths never activate themselves.
		if c.cond != nil && r.Kind.selfActivating() && (c.settles(r.Condition) || compare(r.Condition, *c.cond) == tighter) {
			pending, change := r.Pending, r.change
			r.setPending(nil)
			r.activate(now, ByWAF, "reactivated")
			r.Pending, r.change = pending, change
		}
	}
}

func (r *entry) withdraw(now time.Time) {
	r.setState(StateRetired, now)
	r.log(now, ByWAF, "withdrawn")
}

// reconcilePending updates the pending change of an enforced rule.
func (r *entry) reconcilePending(c *candidate, now time.Time) {
	var want *Change
	switch {
	case c.cond == nil:
		if !r.DeclinedRemoval {
			want = &Change{Remove: true, Loosens: true, Explanation: "Remove the rule, because the map no longer supports it."}
		}
	case c.settles(r.Condition):
	case r.Declined != nil && c.settles(*r.Declined):
	default:
		want = &Change{
			Condition:   *c.cond,
			Loosens:     compare(r.Condition, *c.cond) != tighter,
			Explanation: explain(r.Kind, r.Endpoint, r.field(), *c.cond),
			Trial:       &Trial{Since: now},
		}
	}
	have := r.Pending
	switch {
	case want == nil && have == nil:
	case want == nil:
		r.setPending(nil)
		r.log(now, ByWAF, "change withdrawn")
	case have != nil && have.Remove == want.Remove && (want.Remove || c.settles(have.Condition)):
	default:
		r.setPending(want)
		r.log(now, ByWAF, "change proposed")
	}
}

func relearned(ev Evidence, updated time.Time, cfg AppConfig, now time.Time) bool {
	return !ev.Since.IsZero() && !ev.Since.Before(updated) &&
		now.Sub(ev.Since) >= cfg.RelearnPeriod && ev.Sources >= cfg.MinSources
}

// remind tells once about rules that have been stuck for a long time.
func remind(t *tx, app string, cfg AppConfig) {
	remindOf := func(kind NotificationKind, message string, stuck func(*Rule) bool) {
		var ids []string
		for id, old := range t.rules {
			if old.App != app || old.Reminded || !stuck(&old.Rule) {
				continue
			}
			r := *old
			r.Reminded = true
			t.put(&r)
			ids = append(ids, id)
		}
		if len(ids) > 0 {
			slices.Sort(ids)
			t.notify(Notification{
				ID: "n_" + rand.Text(), Time: t.now, App: app, Kind: kind, Rules: ids,
				Message: fmt.Sprintf(message, len(ids)),
			})
		}
	}
	remindOf(NotifyStillPaused, "%d learned rules are still paused and only log. Approve them to enforce them again, or retire them.",
		func(r *Rule) bool {
			return r.State == StatePaused && t.now.Sub(r.PausedAt) >= cfg.ReminderAfter
		})
	if cfg.Mode != ModeAuto {
		return
	}
	// A few visitors can cause this by sending what the rule should stop, so a
	// person must get to know.
	remindOf(NotifyWaiting, "%d rules have enough evidence but do not activate themselves, because they would have blocked some requests, or it could not be determined. Replay them to see which requests, then approve or reject them.",
		func(r *Rule) bool {
			trial, ok := awaiting(r)
			waited := cfg.ShadowQuiet + cfg.ReminderAfter
			return ok && mature(r, cfg, t.now.Add(-waited)) && t.now.Sub(trial.Since) >= waited
		})
}

// awaiting reports whether a rule may activate itself once it has proved
// itself, and gives the trial it is proving itself in.
func awaiting(r *Rule) (*Trial, bool) {
	if !r.Kind.selfActivating() || r.ApprovalOnly {
		return nil, false
	}
	trial := r.Trial
	if r.State == StateActive && r.Pending != nil && !r.Pending.Loosens {
		trial = r.Pending.Trial
	} else if r.State != StateProposed {
		return nil, false
	}
	return trial, trial != nil
}

// mature reports whether there was enough evidence for the rule at a time.
func mature(r *Rule, cfg AppConfig, at time.Time) bool {
	ev := r.Evidence
	return !ev.Since.IsZero() && !ev.Since.Before(r.UpdatedAt) &&
		at.Sub(ev.Since) >= cfg.MinObserved && ev.Sources >= cfg.MinSources
}

// ready reports whether a rule may activate itself, apart from the replay.
func ready(r *Rule, cfg AppConfig, now time.Time) bool {
	trial, ok := awaiting(r)
	return ok && mature(r, cfg, now) && trial.quietSince(now.Add(-cfg.ShadowQuiet), cfg.objectors())
}

func (e *Engine) activateReady(ctx context.Context, app string, cfg AppConfig) error {
	now := e.store.now()
	if last, ok := e.autoRuns[app]; ok && now.Sub(last) < autoCheckInterval {
		return nil
	}
	var waiting []Rule
	for _, r := range e.store.list(app) {
		if ready(&r, cfg, now) {
			waiting = append(waiting, r)
		}
	}
	if len(waiting) == 0 {
		return nil
	}
	e.autoRuns[app] = now
	reports, err := e.replay(ctx, app, waiting)
	if err != nil {
		return err
	}
	var activated []string
	err = e.update(func(t *tx) error {
		for i, report := range reports {
			// A replay that allowed nothing proves nothing.
			if report.Evaluated == report.WouldBlock || report.against >= cfg.objectors() {
				continue
			}
			r, err := t.get(app, waiting[i].ID)
			if err != nil || r.Version != waiting[i].Version {
				continue
			}
			// Live traffic may have spoken against it during the replay.
			if current := r.snapshot(); !ready(&current, cfg, t.now) {
				continue
			}
			r.activate(t.now, ByWAF, "activated")
			t.put(r)
			activated = append(activated, r.ID)
		}
		return nil
	})
	if err == nil && len(activated) > 0 {
		e.log.Info("rules activated themselves", "app", app, "rules", activated)
	}
	return err
}
