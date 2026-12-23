package adminapi

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/clbi/SelfImprovingWAF/internal/events"
)

var ruleStates = []string{"proposed", "active", "paused", "rejected", "retired"}

// handlerFunc writes a successful answer or returns an error for the client.
type handlerFunc func(w http.ResponseWriter, r *http.Request) error

// appHandlerFunc is a handlerFunc for an app that is known to exist.
type appHandlerFunc func(w http.ResponseWriter, r *http.Request, app string) error

// action is a handler and the access it needs.
type action struct {
	need Access
	do   handlerFunc
}

type methods map[string]action

func (s *API) routes() http.Handler {
	mux := http.NewServeMux()
	for path, m := range map[string]methods{
		"/v1/status":                       {"GET": {AccessRead, s.getStatus}},
		"/v1/apps/{app}/map":               {"GET": {AccessRead, s.forApp(s.getMap)}},
		"/v1/apps/{app}/map/changes":       {"GET": {AccessRead, s.forApp(s.getMapChanges)}},
		"/v1/apps/{app}/examples":          {"GET": {AccessRead, s.forApp(s.getExamples)}, "DELETE": {AccessFull, s.forApp(s.deleteExamples)}},
		"/v1/apps/{app}/rules":             {"GET": {AccessRead, s.forApp(s.getRules)}},
		"/v1/apps/{app}/rules/{id}":        {"GET": {AccessRead, s.forApp(s.getRule)}},
		"/v1/apps/{app}/rules/{id}/replay": {"POST": {AccessRead, s.forApp(s.replayRule)}},
		"/v1/apps/{app}/rules/{id}/approve": {
			"POST": {AccessOperate, s.forApp(s.decideRule("rule.approve", s.deps.Rules.Approve))}},
		"/v1/apps/{app}/rules/{id}/reject": {
			"POST": {AccessOperate, s.forApp(s.decideRule("rule.reject", s.deps.Rules.Reject))}},
		"/v1/apps/{app}/rules/{id}/retire": {
			"POST": {AccessOperate, s.forApp(s.decideRule("rule.retire", s.deps.Rules.Retire))}},
		"/v1/apps/{app}/rules/approve": {
			"POST": {AccessOperate, s.forApp(s.decideRules("rule.approve", s.deps.Rules.ApproveAll))}},
		"/v1/apps/{app}/rules/reject": {
			"POST": {AccessOperate, s.forApp(s.decideRules("rule.reject", s.deps.Rules.RejectAll))}},
		"/v1/apps/{app}/findings": {"GET": {AccessRead, s.forApp(s.getFindings)}},
		"/v1/apps/{app}/scan":     {"POST": {AccessOperate, s.forApp(s.startScan)}},
		"/v1/apps/{app}/deployed": {"POST": {AccessOperate, s.forApp(s.deployed)}},
		"/v1/notifications":       {"GET": {AccessRead, s.getNotifications}},
		"/v1/events":              {"GET": {AccessRead, s.getEvents}},
		"/v1/blocks":              {"GET": {AccessRead, s.getBlocks}, "POST": {AccessOperate, s.addBlock}},
		"/v1/blocks/{id}":         {"DELETE": {AccessOperate, s.removeBlock}},
		"/v1/config":              {"GET": {AccessFull, s.getConfig}, "PUT": {AccessFull, s.putConfig}},
		"/":                       {},
	} {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if err := s.dispatch(m, w, r); err != nil {
				e := toAPIError(err)
				if e.status >= http.StatusInternalServerError {
					s.log.Error("admin request failed", "method", r.Method, "path", r.URL.Path, "error", err)
				}
				writeError(w, e)
			}
		})
	}
	return mux
}

func (s *API) dispatch(m methods, w http.ResponseWriter, r *http.Request) error {
	if len(m) == 0 {
		return errorf(http.StatusNotFound, "not_found", "no such endpoint in the admin API")
	}
	method := r.Method
	if method == http.MethodHead {
		method = http.MethodGet
	}
	act, ok := m[method]
	if !ok {
		allowed := make([]string, 0, len(m)+1)
		for name := range m {
			allowed = append(allowed, name)
			if name == http.MethodGet {
				allowed = append(allowed, http.MethodHead)
			}
		}
		slices.Sort(allowed)
		w.Header().Set("Allow", strings.Join(allowed, ", "))
		return errorf(http.StatusMethodNotAllowed, "method_not_allowed", "%s is not allowed here", r.Method)
	}
	if from := callerOf(r); from == nil || !from.access.includes(act.need) {
		if from != nil {
			s.log.Warn("admin request refused", "reason", "insufficient_access", "by", from.name,
				"method", r.Method, "path", r.URL.Path, "remote", r.RemoteAddr)
		}
		return errorf(http.StatusForbidden, "insufficient_access", "this needs a token with %s access", act.need)
	}
	if method != http.MethodGet {
		if err := checkContentType(r); err != nil {
			return err
		}
	}
	return act.do(w, r)
}

func (s *API) forApp(h appHandlerFunc) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		name := r.PathValue("app")
		if !slices.ContainsFunc(s.deps.Apps.Apps(), func(a App) bool { return a.Name == name }) {
			return errorf(http.StatusNotFound, "unknown_app", "there is no app named %q", name)
		}
		return h(w, r, name)
	}
}

// audit logs an attempted change and its outcome. more is further keys and values.
func (s *API) audit(r *http.Request, action, app, target string, err error, more ...any) {
	result := "ok"
	if err != nil {
		result = toAPIError(err).code
	}
	args := []any{"action", action, "app", app, "target", target, "result", result,
		"by", callerOf(r).name, "remote", r.RemoteAddr}
	s.log.Info("admin change", append(args, more...)...)
}

// changeContext lets a change finish even if the client disconnects.
func changeContext(r *http.Request) context.Context {
	return context.WithoutCancel(r.Context())
}

func (s *API) getStatus(w http.ResponseWriter, r *http.Request) error {
	if _, err := parseQuery(r); err != nil {
		return err
	}
	apps := slices.Clone(s.deps.Apps.Apps())
	slices.SortFunc(apps, func(a, b App) int { return strings.Compare(a.Name, b.Name) })
	if apps == nil {
		apps = []App{}
	}
	type client struct {
		Name   string `json:"name"`
		Access Access `json:"access"`
	}
	c := callerOf(r)
	writeJSON(w, http.StatusOK, struct {
		Version       string    `json:"version"`
		StartedAt     time.Time `json:"started_at"`
		UptimeSeconds int64     `json:"uptime_seconds"`
		Client        client    `json:"client"` // who is asking
		Apps          []App     `json:"apps"`
	}{s.deps.Version, s.deps.Started.UTC(), int64(time.Since(s.deps.Started).Seconds()), client{c.name, c.access}, apps})
	return nil
}

func (s *API) getMap(w http.ResponseWriter, r *http.Request, app string) error {
	if _, err := parseQuery(r); err != nil {
		return err
	}
	w.Header().Set("Vary", "Accept")
	if prefersMarkdown(r.Header.Values("Accept")) {
		var text bytes.Buffer
		if err := s.deps.Map.WriteMarkdown(r.Context(), app, &text); err != nil {
			return err
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Write(text.Bytes())
		return nil
	}
	m, err := s.deps.Map.Map(r.Context(), app)
	if err != nil {
		return err
	}
	m.Endpoints = slices.Clone(m.Endpoints)
	slices.SortFunc(m.Endpoints, func(a, b Endpoint) int {
		return strings.Compare(a.Path+" "+a.Method, b.Path+" "+b.Method)
	})
	if m.Endpoints == nil {
		m.Endpoints = []Endpoint{}
	}
	for i := range m.Endpoints {
		if m.Endpoints[i].Fields == nil {
			m.Endpoints[i].Fields = []Field{}
		}
	}
	writeJSON(w, http.StatusOK, m)
	return nil
}

func (s *API) getMapChanges(w http.ResponseWriter, r *http.Request, app string) error {
	q, err := parseQuery(r, "since", "limit", "cursor")
	if err != nil {
		return err
	}
	var since time.Time
	if v := q.Get("since"); v != "" {
		if since, err = time.Parse(time.RFC3339, v); err != nil {
			return errorf(http.StatusBadRequest, "invalid_query", "since must be a time such as 2026-01-31T12:00:00Z")
		}
	}
	changes, err := s.deps.Map.Changes(r.Context(), app, since)
	if err != nil {
		return err
	}
	p, err := paginate(q, changes, func(c MapChange) string { return timeKey(c.Time, c.ID) }, false)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

func (s *API) getExamples(w http.ResponseWriter, r *http.Request, app string) error {
	q, err := parseQuery(r, "endpoint", "limit", "cursor")
	if err != nil {
		return err
	}
	endpoint := q.Get("endpoint")
	if endpoint != "" {
		if err := checkEndpoint(endpoint); err != nil {
			return err
		}
	}
	examples, err := s.deps.Examples.Examples(r.Context(), app, endpoint)
	if err != nil {
		return err
	}
	p, err := paginate(q, examples, func(e Example) string { return timeKey(e.Time, e.ID) }, true)
	if err != nil {
		return err
	}
	for i := range p.Items {
		fields := make([]ExampleField, len(p.Items[i].Fields))
		copy(fields, p.Items[i].Fields)
		for j := range fields {
			if fields[j].Masked {
				fields[j].Value = ""
			}
		}
		p.Items[i].Fields = fields
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

func (s *API) deleteExamples(w http.ResponseWriter, r *http.Request, app string) error {
	q, err := parseQuery(r, "endpoint")
	if err != nil {
		return err
	}
	// A body with an endpoint in it must not be mistaken for "delete all".
	if err := decodeBody(r, &struct{}{}); err != nil {
		return err
	}
	endpoint, target := q.Get("endpoint"), "all"
	if endpoint != "" {
		if err := checkEndpoint(endpoint); err != nil {
			return err
		}
		target = endpoint
	}
	n, err := s.deps.Examples.DeleteExamples(changeContext(r), app, endpoint)
	s.audit(r, "examples.delete", app, target, err)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]int{"deleted": n})
	return nil
}

func (s *API) getRules(w http.ResponseWriter, r *http.Request, app string) error {
	q, err := parseQuery(r, "state", "pending", "limit", "cursor")
	if err != nil {
		return err
	}
	state := q.Get("state")
	if state != "" && !slices.Contains(ruleStates, state) {
		return errorf(http.StatusBadRequest, "invalid_query", "state must be one of %s", strings.Join(ruleStates, ", "))
	}
	pending := q.Get("pending")
	if q.Has("pending") && pending != "true" && pending != "false" {
		return errorf(http.StatusBadRequest, "invalid_query", "pending must be true or false")
	}
	rules, err := s.deps.Rules.Rules(r.Context(), app)
	if err != nil {
		return err
	}
	rules = slices.DeleteFunc(slices.Clone(rules), func(r Rule) bool {
		return state != "" && r.State != state || pending != "" && (r.Pending != nil) != (pending == "true")
	})
	p, err := paginate(q, rules, func(r Rule) string { return r.ID }, false)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

func (s *API) replayRule(w http.ResponseWriter, r *http.Request, app string) error {
	if _, err := parseQuery(r); err != nil {
		return err
	}
	if err := decodeBody(r, &struct{}{}); err != nil {
		return err
	}
	report, err := s.deps.Rules.Replay(r.Context(), app, r.PathValue("id"))
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, report)
	return nil
}

func (s *API) getRule(w http.ResponseWriter, r *http.Request, app string) error {
	if _, err := parseQuery(r); err != nil {
		return err
	}
	rules, err := s.deps.Rules.Rules(r.Context(), app)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(rules, func(rule Rule) bool { return rule.ID == r.PathValue("id") })
	if i < 0 {
		return ErrNotFound
	}
	writeJSON(w, http.StatusOK, rules[i])
	return nil
}

const maxActorLength = 200

// decider tells who sent a decision. actor is what the client says about it.
func decider(r *http.Request, actor string) (Decider, error) {
	if len(actor) > maxActorLength || strings.ContainsFunc(actor, unicode.IsControl) {
		return Decider{}, errorf(http.StatusBadRequest, "invalid_body", "actor can be at most %d bytes, without control characters", maxActorLength)
	}
	return Decider{Client: callerOf(r).name, Actor: actor}, nil
}

func (s *API) decideRule(action string, decide func(context.Context, string, string, int64, Decider) (Rule, error)) appHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, app string) error {
		if _, err := parseQuery(r); err != nil {
			return err
		}
		var body struct {
			Version int64  `json:"version"`
			Actor   string `json:"actor"`
		}
		if err := decodeBody(r, &body); err != nil {
			return err
		}
		if body.Version < 1 {
			return errorf(http.StatusBadRequest, "invalid_body", "version is required: the version of the rule you looked at")
		}
		by, err := decider(r, body.Actor)
		if err != nil {
			return err
		}
		id := r.PathValue("id")
		rule, err := decide(changeContext(r), app, id, body.Version, by)
		s.audit(r, action, app, id, err, "claimed_actor", by.Actor)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, rule)
		return nil
	}
}

// decideRules decides on several rules at once. Each one succeeds or fails on its
// own, since a rule that has changed is no reason to look at the rest again.
func (s *API) decideRules(action string, decide func(context.Context, string, []RuleChoice, Decider) ([]RuleOutcome, error)) appHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, app string) error {
		if _, err := parseQuery(r); err != nil {
			return err
		}
		var body struct {
			Rules []RuleChoice `json:"rules"`
			Actor string       `json:"actor"`
		}
		if err := decodeBody(r, &body); err != nil {
			return err
		}
		if len(body.Rules) == 0 || len(body.Rules) > maxLimit {
			return errorf(http.StatusBadRequest, "invalid_body", "rules must list between 1 and %d rules", maxLimit)
		}
		seen := map[string]bool{}
		for _, c := range body.Rules {
			if c.ID == "" || c.Version < 1 || seen[c.ID] {
				return errorf(http.StatusBadRequest, "invalid_body", "each rule needs its id and the version you looked at, and can only be listed once")
			}
			seen[c.ID] = true
		}
		by, err := decider(r, body.Actor)
		if err != nil {
			return err
		}
		outcomes, err := decide(changeContext(r), app, body.Rules, by)
		if err != nil {
			s.audit(r, action, app, "several", err, "claimed_actor", by.Actor)
			return err
		}
		type item struct {
			ID    string     `json:"id"`
			Rule  *Rule      `json:"rule,omitempty"`
			Error *errorBody `json:"error,omitempty"`
		}
		items := make([]item, len(outcomes))
		for i, o := range outcomes {
			items[i].ID = body.Rules[i].ID
			s.audit(r, action, app, items[i].ID, o.Err, "claimed_actor", by.Actor)
			if o.Err != nil {
				e := toAPIError(o.Err).body()
				items[i].Error = &e
			} else {
				items[i].Rule = &outcomes[i].Rule
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
		return nil
	}
}

func (s *API) getFindings(w http.ResponseWriter, r *http.Request, app string) error {
	q, err := parseQuery(r, "limit", "cursor")
	if err != nil {
		return err
	}
	findings, err := s.deps.Scanner.Findings(r.Context(), app)
	if err != nil {
		return err
	}
	p, err := paginate(q, findings, func(f Finding) string { return timeKey(f.Time, f.ID) }, true)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

func (s *API) startScan(w http.ResponseWriter, r *http.Request, app string) error {
	if _, err := parseQuery(r); err != nil {
		return err
	}
	if err := decodeBody(r, &struct{}{}); err != nil {
		return err
	}
	err := s.deps.Scanner.StartScan(changeContext(r), app)
	s.audit(r, "scan.start", app, "", err)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "started"})
	return nil
}

func (s *API) deployed(w http.ResponseWriter, r *http.Request, app string) error {
	if _, err := parseQuery(r); err != nil {
		return err
	}
	var body struct {
		Endpoints []string `json:"endpoints"`
	}
	if err := decodeBody(r, &body); err != nil {
		return err
	}
	for _, e := range body.Endpoints {
		if err := checkEndpoint(e); err != nil {
			return err
		}
	}
	// Pause first, so that the scan cannot relearn a rule before it is paused.
	var err error
	if len(body.Endpoints) > 0 {
		err = s.deps.Rules.EndpointsChanged(changeContext(r), app, body.Endpoints)
	}
	if err == nil {
		err = s.deps.Deploys.AppUpdated(app)
		if errors.Is(err, ErrNotScanned) && len(body.Endpoints) > 0 {
			err = nil // the rules are paused, and there is no scan to start
		}
	}
	s.audit(r, "app.deployed", app, strings.Join(body.Endpoints, ", "), err)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
	return nil
}

func (s *API) getNotifications(w http.ResponseWriter, r *http.Request) error {
	q, err := parseQuery(r, "limit", "cursor")
	if err != nil {
		return err
	}
	notifications, err := s.deps.Notifications.Notifications(r.Context())
	if err != nil {
		return err
	}
	p, err := paginate(q, notifications, func(n Notification) string { return timeKey(n.Time, n.ID) }, true)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

func (s *API) getConfig(w http.ResponseWriter, r *http.Request) error {
	if _, err := parseQuery(r); err != nil {
		return err
	}
	content, etag, err := s.deps.Config.read()
	if err != nil {
		return err
	}
	w.Header().Set("ETag", etag) // also on errors, so that the file can be replaced
	// Someone may have edited the file since it was loaded, and only a valid
	// one is known to have no secrets in it.
	if err := s.deps.Config.Validate(content); err != nil {
		return errorf(http.StatusConflict, "invalid_config", "the configuration file on disk is not valid, and not in use: %v", err)
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Write(content)
	return nil
}

func (s *API) putConfig(w http.ResponseWriter, r *http.Request) error {
	if _, err := parseQuery(r); err != nil {
		return err
	}
	etag := r.Header.Get("If-Match")
	if etag == "" {
		return errorf(http.StatusPreconditionRequired, "if_match_required", "send the ETag from GET /v1/config in If-Match")
	}
	content, err := readBody(r)
	if err != nil {
		return err
	}
	etag, err = s.deps.Config.replace(changeContext(r), etag, content)
	s.audit(r, "config.replace", "", s.deps.Config.Path, err)
	if err != nil {
		return err
	}
	s.deps.Events.Add(events.Event{Type: events.ConfigChanged, By: callerOf(r).name})
	w.Header().Set("ETag", etag)
	writeJSON(w, http.StatusOK, map[string]string{"status": "reloaded"})
	return nil
}
