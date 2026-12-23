package rules

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	day    = 24 * time.Hour
	public = "203.0.113.9:4000"
)

var start = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// fakes stands in for the map, the scanner and the parser.
type fakes struct {
	mu       sync.Mutex
	snap     Snapshot
	examples []Example
	findings []Finding
	parseErr error
	panics   bool
}

func (f *fakes) Snapshot(context.Context, string) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snap, nil
}

func (f *fakes) EachExample(_ context.Context, _ string, fn func(Example) error) error {
	for _, x := range f.examples {
		if err := fn(x); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakes) Findings(context.Context, string) ([]Finding, error) { return f.findings, nil }

func (f *fakes) Parse(_ string, r *http.Request) (Request, error) {
	if f.panics {
		panic("broken parser")
	}
	return parse(r), f.parseErr
}

func value(s string) Value {
	if _, err := strconv.ParseInt(s, 10, 64); err == nil {
		return Value{Text: s, Type: TypeInteger}
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return Value{Text: s, Type: TypeNumber}
	}
	return Value{Text: s, Type: TypeString}
}

func parse(r *http.Request) Request {
	req := Request{Method: r.Method, Incomplete: r.Header.Get("Incomplete") != ""}
	for _, s := range strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/") {
		req.Path = append(req.Path, value(s))
	}
	for name, values := range r.URL.Query() {
		for _, v := range values {
			req.Fields = append(req.Fields, FieldValue{In: InQuery, Name: name, Value: value(v)})
		}
	}
	return req
}

type fixture struct {
	*Engine
	t   *testing.T
	f   *fakes
	now time.Time
	dir string
	log bytes.Buffer
}

func ptr[T any](v T) *T { return &v }

func orders(since time.Time) MapEndpoint {
	return MapEndpoint{
		Endpoint: Endpoint{"POST", "/orders/{id}"}, LearnedSince: since, FirstSeen: since, Sources: 50, Requests: 500,
		Fields: []MapField{
			{FieldRef: FieldRef{InPath, "id"}, Types: []string{TypeInteger}, FirstSeen: since, Sources: 50},
			{FieldRef: FieldRef{InQuery, "quantity"}, Types: []string{TypeInteger}, Min: ptr(1.0), Max: ptr(50.0), SteadyFor: 100, FirstSeen: since, Sources: 50},
			{FieldRef: FieldRef{InQuery, "note"}, Types: []string{TypeString}, MaxLength: ptr(5), SteadyFor: 100, FirstSeen: since, Sources: 50},
		},
	}
}

func newFixture(t *testing.T, app AppConfig) *fixture {
	t.Helper()
	x := &fixture{t: t, now: start, dir: t.TempDir()}
	x.f = &fakes{
		snap: Snapshot{Endpoints: []MapEndpoint{orders(start)}},
		examples: []Example{
			{ID: "x1", Time: start, Source: "a", Request: parse(httptest.NewRequest("POST", "/orders/1?quantity=3&note=hi", nil))},
		},
		findings: []Finding{{Path: "/admin", Sensitive: true, FoundAt: start}, {Path: "/about", FoundAt: start}},
	}
	if app.Headroom == 0 {
		app.Headroom = -1
	}
	x.open(app)
	return x
}

func (x *fixture) open(app AppConfig) {
	x.t.Helper()
	store, err := OpenStore(x.dir)
	if err != nil {
		x.t.Fatal(err)
	}
	store.now = func() time.Time { return x.now }
	x.engine(store, app)
}

func (x *fixture) engine(store *Store, app AppConfig) {
	x.t.Helper()
	e, err := New(store, Config{Apps: map[string]AppConfig{"shop": app}},
		Sources{x.f, x.f, x.f, x.f}, slog.New(slog.NewTextHandler(&x.log, nil)))
	if err != nil {
		x.t.Fatal(err)
	}
	x.Engine = e
}

func (x *fixture) sync() {
	x.t.Helper()
	if err := x.Sync(context.Background(), "shop"); err != nil {
		x.t.Fatal(err)
	}
}

func (x *fixture) rule(kind Kind, field string) Rule {
	x.t.Helper()
	rules, err := x.Rules("shop")
	if err != nil {
		x.t.Fatal(err)
	}
	for _, r := range rules {
		if r.Kind == kind && r.field().Name == field {
			return r
		}
	}
	x.t.Fatalf("no %s rule for %q", kind, field)
	return Rule{}
}

func (x *fixture) approve(kind Kind, field string) Rule {
	x.t.Helper()
	r := x.rule(kind, field)
	r, err := x.Approve("shop", r.ID, r.Version, Decider{})
	if err != nil {
		x.t.Fatal(err)
	}
	return r
}

func (x *fixture) send(method, target, client string) *httptest.ResponseRecorder {
	x.t.Helper()
	h, err := x.Middleware("shop", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	if err != nil {
		x.t.Fatal(err)
	}
	r := httptest.NewRequest(method, target, nil)
	r.RemoteAddr = client
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func (x *fixture) wantState(kind Kind, field string, want State) Rule {
	x.t.Helper()
	r := x.rule(kind, field)
	if r.State != want {
		x.t.Fatalf("%s rule for %q is %s, want %s", kind, field, r.State, want)
	}
	return r
}

func (x *fixture) wantStatus(method, target string, want int) {
	x.t.Helper()
	if got := x.send(method, target, public).Code; got != want {
		x.t.Errorf("%s %s gave %d, want %d", method, target, got, want)
	}
}

func (x *fixture) update(changes ...AppChange) {
	x.t.Helper()
	if err := x.AppUpdated(Update{App: "shop", Source: UpdateFromScan, Time: x.now, Changes: changes}); err != nil {
		x.t.Fatal(err)
	}
}

func TestVerdicts(t *testing.T) {
	req := func(method, target string) Request { return parse(httptest.NewRequest(method, target, nil)) }
	masked := func(r Request) Request {
		for i := range r.Fields {
			r.Fields[i].Value = Value{Masked: true}
		}
		return r
	}
	maskedPath := func(r Request) Request {
		r.Path[len(r.Path)-1] = Value{Masked: true}
		return r
	}
	incomplete := func(r Request) Request { r.Incomplete = true; return r }
	from := func(r Request, ip string) Request { r.Client = netip.MustParseAddr(ip); return r }

	quantity := FieldRef{InQuery, "quantity"}
	order := Endpoint{"POST", "/orders/{id}"}
	method := newMatcher(KindMethod, Endpoint{Path: "/users/{id}"}, FieldRef{}, Condition{Methods: []string{"GET"}, Except: []string{"/users/me"}})
	unknown := newMatcher(KindUnknownField, order, FieldRef{}, Condition{Fields: []FieldRef{quantity}})
	typ := newMatcher(KindType, order, quantity, Condition{Types: []string{TypeNumber}})
	idType := newMatcher(KindType, order, FieldRef{InPath, "id"}, Condition{Types: []string{TypeInteger}})
	limits := newMatcher(KindLimits, order, quantity, Condition{Min: ptr(1.0), Max: ptr(50.0)})
	length := newMatcher(KindLimits, order, FieldRef{InQuery, "note"}, Condition{MaxLength: ptr(3)})
	paths := newMatcher(KindUnknownPath, Endpoint{}, FieldRef{}, Condition{Paths: []string{"/", "/users/{id}", "/a/b"}})
	access := newMatcher(KindAccess, Endpoint{Path: "/admin"}, FieldRef{}, Condition{Networks: defaultAccessNetworks})

	for _, c := range []struct {
		name string
		m    *matcher
		req  Request
		want Verdict
	}{
		{"method allowed", method, req("GET", "/users/1"), Allowed},
		{"method blocked", method, req("DELETE", "/users/1"), Violates},
		{"method other path", method, req("DELETE", "/orders/1"), NotApplicable},
		{"method overlapping path", method, req("DELETE", "/users/me"), NotApplicable},
		{"method masked path", method, maskedPath(req("DELETE", "/users/1")), Undetermined},
		{"field known", unknown, req("POST", "/orders/1?quantity=1"), Allowed},
		{"field unknown", unknown, req("POST", "/orders/1?isAdmin=1"), Violates},
		{"field unknown although masked", unknown, masked(req("POST", "/orders/1?isAdmin=1")), Violates},
		{"fields missing", unknown, incomplete(req("POST", "/orders/1?quantity=1")), Undetermined},
		{"field other method", unknown, req("GET", "/orders/1?isAdmin=1"), NotApplicable},
		{"HEAD follows GET", newMatcher(KindUnknownField, Endpoint{"GET", "/a"}, FieldRef{}, Condition{}), req("HEAD", "/a?x=1"), Violates},
		{"type right", typ, req("POST", "/orders/1?quantity=1"), Allowed},
		{"type wrong", typ, req("POST", "/orders/1?quantity=x"), Violates},
		{"type wrong in a repeated field", typ, req("POST", "/orders/1?quantity=1&quantity=x"), Violates},
		{"type absent", typ, req("POST", "/orders/1"), NotApplicable},
		{"type masked", typ, masked(req("POST", "/orders/1?quantity=1")), Undetermined},
		{"type in path right", idType, req("POST", "/orders/1"), Allowed},
		{"type in path wrong", idType, req("POST", "/orders/x"), Violates},
		{"type in path masked", idType, maskedPath(req("POST", "/orders/1")), Undetermined},
		{"range inside", limits, req("POST", "/orders/1?quantity=50"), Allowed},
		{"range above", limits, req("POST", "/orders/1?quantity=51"), Violates},
		{"range below", limits, req("POST", "/orders/1?quantity=-1"), Violates},
		{"range not a number", limits, req("POST", "/orders/1?quantity=NaN"), Violates},
		{"range masked", limits, masked(req("POST", "/orders/1?quantity=5")), Undetermined},
		{"length inside", length, req("POST", "/orders/1?note=%C3%A5%C3%A4%C3%B6"), Allowed},
		{"length above", length, req("POST", "/orders/1?note=long"), Violates},
		{"length masked", length, masked(req("POST", "/orders/1?note=long")), Undetermined},
		{"path known", paths, req("GET", "/users/1"), Allowed},
		{"path root", paths, req("GET", "/"), Allowed},
		{"path unknown", paths, req("GET", "/secret"), Violates},
		{"path masked", paths, maskedPath(req("GET", "/a/b")), Undetermined},
		{"access inside", access, from(req("GET", "/admin"), "10.1.2.3"), Allowed},
		{"access mapped address", access, from(req("GET", "/admin"), "::ffff:10.1.2.3"), Allowed},
		{"access outside", access, from(req("GET", "/admin/users"), "203.0.113.1"), Violates},
		{"access other spelling", access, from(req("GET", "//ADMIN;x=1/"), "203.0.113.1"), Violates},
		{"access format", access, from(req("GET", "/admin.json"), "203.0.113.1"), Violates},
		{"access trailing space and dot", access, from(req("GET", "/admin.%20/"), "203.0.113.1"), Violates},
		{"access public script", access, from(req("GET", "/admin.js"), "203.0.113.1"), NotApplicable},
		{"access other path", access, from(req("GET", "/administrators"), "203.0.113.1"), NotApplicable},
		{"access unknown client", access, req("GET", "/admin"), Undetermined},
	} {
		if got := c.m.evaluate(&c.req); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		name      string
		old, next Condition
		want      change
	}{
		{"same", Condition{Methods: []string{"GET", "PUT"}}, Condition{Methods: []string{"PUT", "GET"}}, same},
		{"fewer methods", Condition{Methods: []string{"GET", "PUT"}}, Condition{Methods: []string{"GET"}}, tighter},
		{"other methods", Condition{Methods: []string{"GET", "PUT"}}, Condition{Methods: []string{"POST"}}, looser},
		{"narrower type", Condition{Types: []string{TypeNumber}}, Condition{Types: []string{TypeInteger}}, tighter},
		{"wider type", Condition{Types: []string{TypeInteger}}, Condition{Types: []string{TypeNumber}}, looser},
		{"narrower range", Condition{Min: ptr(0.0), Max: ptr(9.0)}, Condition{Min: ptr(1.0), Max: ptr(9.0)}, tighter},
		{"moved range", Condition{Min: ptr(0.0), Max: ptr(9.0)}, Condition{Min: ptr(1.0), Max: ptr(10.0)}, looser},
		{"dropped bound", Condition{Max: ptr(9.0)}, Condition{}, looser},
		{"new exception", Condition{}, Condition{Except: []string{"/users/me"}}, looser},
		{"smaller network", Condition{Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
			Condition{Networks: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}, tighter},
		{"larger network", Condition{Networks: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}},
			Condition{Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}, looser},
	} {
		if got := compare(c.old, c.next); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

func TestGenerate(t *testing.T) {
	snap := Snapshot{Endpoints: []MapEndpoint{
		orders(start),
		{Endpoint: Endpoint{"GET", "/orders/{id}"}, LearnedSince: start},
		{Endpoint: Endpoint{"GET", "/orders/latest"}, LearnedSince: start, Fields: []MapField{
			{FieldRef: FieldRef{InQuery, "customerId"}, Types: []string{TypeInteger}, Min: ptr(1.0), Max: ptr(9.0)},
		}},
	}}
	got, err := fromMap("shop", snap, AppConfig{Headroom: 0.5})
	if err != nil {
		t.Fatal(err)
	}
	find := func(kind Kind, e Endpoint, f FieldRef) *candidate { return got[ruleID("shop", kind, e, f)] }

	m := find(KindMethod, Endpoint{Path: "/orders/{other}"}, FieldRef{})
	if m == nil || !slices.Equal(m.cond.Methods, []string{"GET", "HEAD", "POST"}) || !slices.Equal(m.cond.Except, []string{"/orders/latest"}) {
		t.Errorf("method rule: %+v", m)
	}
	post := Endpoint{"POST", "/orders/{id}"}
	if c := find(KindLimits, post, FieldRef{InQuery, "quantity"}); c == nil || *c.cond.Min != 0 || *c.cond.Max != 75 {
		t.Errorf("range should have headroom but not allow negative numbers: %+v", c)
	}
	if c := find(KindType, post, FieldRef{InQuery, "note"}); c == nil || c.cond != nil {
		t.Errorf("a text field should speak against a type rule: %+v", c)
	}
	if find(KindLimits, Endpoint{"GET", "/orders/latest"}, FieldRef{InQuery, "customerId"}) != nil {
		t.Error("an identifier got a range")
	}
	if _, err := fromMap("shop", Snapshot{Endpoints: []MapEndpoint{orders(start), orders(start)}}, AppConfig{}); err == nil {
		t.Error("a map with the same endpoint twice was accepted")
	}
}

func TestApproveMode(t *testing.T) {
	x := newFixture(t, AppConfig{})
	x.sync()
	x.now = x.now.Add(30 * day)
	x.sync()
	rules, _ := x.Rules("shop")
	for _, r := range rules {
		if r.State != StateProposed {
			t.Errorf("%s rule is %s without approval", r.Kind, r.State)
		}
	}

	x.wantStatus("POST", "/orders/1?quantity=51", 200)
	r := x.rule(KindLimits, "quantity")
	if r.Trial.Hits != 1 || !strings.Contains(x.log.String(), r.ID) {
		t.Errorf("the shadow hit was not recorded: %+v", r.Trial)
	}
	if _, err := x.Approve("shop", r.ID, r.Version+1, Decider{}); !errors.Is(err, ErrOutdated) {
		t.Errorf("approving another version gave %v", err)
	}
	r = x.approve(KindLimits, "quantity")
	x.wantStatus("POST", "/orders/1?quantity=50", 200)
	w := x.send("POST", "/orders/1?quantity=51", public)
	if w.Code != 403 || strings.Contains(w.Body.String(), r.ID) || strings.Contains(w.Body.String(), "quantity") {
		t.Errorf("blocked answer: %d %q", w.Code, w.Body)
	}
	_, event, _ := strings.Cut(strings.TrimSpace(w.Body.String()), "Event ID: ")
	if !strings.Contains(x.log.String(), "event="+event) {
		t.Error("the log does not mention the event ID")
	}
	if x.rule(KindLimits, "quantity").Blocked != 1 {
		t.Error("the block was not counted")
	}
	if _, err := x.Approve("shop", r.ID, r.Version, Decider{}); !errors.Is(err, ErrState) {
		t.Errorf("approving an active rule gave %v", err)
	}
	if _, err := x.Approve("other", r.ID, r.Version, Decider{}); !errors.Is(err, ErrUnknownApp) {
		t.Errorf("an unknown app gave %v", err)
	}
	if _, err := x.Approve("shop", "r_none", 1, Decider{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown rule gave %v", err)
	}
}

func TestAutoMode(t *testing.T) {
	x := newFixture(t, AppConfig{Mode: ModeAuto})
	x.sync()
	x.now = start.Add(7*day - time.Minute)
	x.sync()
	x.wantState(KindLimits, "quantity", StateProposed)

	// Shadow hits from several sources delay their own rule only.
	for _, client := range []string{"203.0.113.9:1", "198.51.100.9:1", "192.0.2.9:1"} {
		x.send("POST", "/orders/1?quantity=51", client)
	}
	x.now = start.Add(7 * day)
	x.sync()
	x.wantState(KindLimits, "quantity", StateProposed)
	x.wantState(KindUnknownField, "", StateActive)
	x.now = x.now.Add(day)
	x.sync()
	x.wantState(KindLimits, "quantity", StateActive)

	// These never activate themselves.
	x.wantState(KindUnknownPath, "", StateProposed)
	x.wantState(KindAccess, "", StateProposed)

	// More is seen as normal. Loosening waits for approval, however long.
	x.f.snap.Endpoints[0].Fields[1].Max = ptr(80.0)
	x.f.snap.Endpoints[0].Fields[0].Types = []string{TypeString}
	x.sync()
	x.now = x.now.Add(60 * day)
	x.sync()
	x.wantStatus("POST", "/orders/1?quantity=80", 403)
	if p := x.wantState(KindLimits, "quantity", StateActive).Pending; p == nil || !p.Loosens {
		t.Errorf("pending: %+v", p)
	}
	if p := x.wantState(KindType, "id", StateActive).Pending; p == nil || !p.Remove {
		t.Errorf("pending removal: %+v", p)
	}
	x.approve(KindLimits, "quantity")
	x.wantStatus("POST", "/orders/1?quantity=80", 200)
	x.approve(KindType, "id")
	x.wantState(KindType, "id", StateRetired)

	// Tightening an active rule does not need approval.
	x.f.snap.Endpoints[0].Fields[1].Max = ptr(40.0)
	x.sync()
	x.wantStatus("POST", "/orders/1?quantity=60", 200)
	x.now = x.now.Add(2 * day)
	x.sync()
	x.wantStatus("POST", "/orders/1?quantity=60", 403)
}

func TestFewVisitorsCannotKeepProtectionOff(t *testing.T) {
	x := newFixture(t, AppConfig{Mode: ModeAuto})
	odd := parse(httptest.NewRequest("POST", "/orders/1?quantity=99&isAdmin=1", nil))
	x.f.examples = append(x.f.examples, Example{ID: "odd1", Source: "odd1", Request: odd}, Example{ID: "odd2", Source: "odd2", Request: odd})
	x.sync()
	x.now = start.Add(7 * day)
	// Two networks, however many addresses and requests.
	for _, client := range []string{"203.0.113.9:1", "203.0.113.10:1", "198.51.100.9:1", "203.0.113.11:1"} {
		x.send("POST", "/orders/1?quantity=99&isAdmin=1", client)
	}
	x.sync()
	x.wantState(KindLimits, "quantity", StateActive)
	x.wantState(KindUnknownField, "", StateActive)

	// In an app where one source is enough to learn from, its word counts.
	x = newFixture(t, AppConfig{Mode: ModeAuto, MinSources: 1})
	x.sync()
	x.now = start.Add(7 * day)
	x.wantStatus("POST", "/orders/1?quantity=99", 200)
	x.sync()
	x.wantState(KindLimits, "quantity", StateProposed)
}

func TestNoWayAroundEnforcedRules(t *testing.T) {
	x := newFixture(t, AppConfig{})
	x.f.snap.Endpoints = append(x.f.snap.Endpoints, MapEndpoint{Endpoint: Endpoint{"GET", "/Orders/list"}, LearnedSince: start})
	x.sync()
	for _, r := range mustRules(t, x) {
		if r.Kind == KindUnknownField && r.Endpoint.Method == "POST" {
			if _, err := x.Approve("shop", r.ID, r.Version, Decider{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	x.wantStatus("POST", "/orders/1?quantity=2", 200)
	x.wantStatus("POST", "/ORDERS/1?isAdmin=1", 403)
	x.wantStatus("POST", "/ORDERS/1?quantity=2", 200)

	h, _ := x.Middleware("shop", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	r := httptest.NewRequest("POST", "/orders/1?quantity=2", nil)
	r.Header.Set("Incomplete", "1")
	w := httptest.NewRecorder()
	if h.ServeHTTP(w, r); w.Code != 403 {
		t.Errorf("a request that could not be read gave %d", w.Code)
	}
}

func mustRules(t *testing.T, x *fixture) []Rule {
	t.Helper()
	list, err := x.Rules("shop")
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestAutoModeNeedsEvidence(t *testing.T) {
	for name, change := range map[string]func(*fakes){
		"few sources": func(f *fakes) { f.snap.Endpoints[0].Fields[1].Sources = 19 },
		"no examples": func(f *fakes) { f.examples = nil },
		"replay blocks everything": func(f *fakes) {
			f.examples[0].Request.Fields[0].Text = "99"
			f.examples[0].Request.Fields[1].Text = "99"
		},
		"replay blocks several sources": func(f *fakes) {
			for _, source := range []string{"b", "c", "d"} {
				odd := parse(httptest.NewRequest("POST", "/orders/1?quantity=99", nil))
				f.examples = append(f.examples, Example{ID: source, Source: source, Request: odd})
			}
		},
		"replay is masked": func(f *fakes) {
			f.examples[0].Request.Fields[0].Masked, f.examples[0].Request.Fields[1].Masked = true, true
		},
		"no learning period": func(f *fakes) {
			f.snap.Endpoints[0].LearnedSince = time.Time{}
			f.snap.Endpoints[0].Fields[1].FirstSeen = time.Time{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := newFixture(t, AppConfig{Mode: ModeAuto})
			for i := range x.f.examples[0].Request.Fields {
				x.f.examples[0].Request.Fields[i] = FieldValue{InQuery, "quantity", value("3")}
			}
			change(x.f)
			x.sync()
			x.now = x.now.Add(30 * day)
			x.sync()
			x.wantState(KindLimits, "quantity", StateProposed)
		})
	}
}

func TestTellsWhenARuleCannotActivateItself(t *testing.T) {
	x := newFixture(t, AppConfig{Mode: ModeAuto})
	// Some visitors sign up as administrators before the rule is in force.
	for _, source := range []string{"b", "c", "d"} {
		x.f.examples = append(x.f.examples, Example{ID: "x" + source, Time: start, Source: source,
			Request: parse(httptest.NewRequest("POST", "/orders/1?role=admin", nil))})
	}
	x.sync()
	x.now = start.Add(10 * day)
	x.sync()
	x.wantState(KindLimits, "quantity", StateActive)
	x.wantState(KindUnknownField, "", StateProposed)
	if n := x.Notifications(); len(n) != 0 {
		t.Errorf("told too early: %+v", n)
	}
	x.now = start.Add(15 * day)
	x.sync()
	x.sync()
	want := x.rule(KindUnknownField, "").ID
	if n := x.Notifications(); len(n) != 1 || n[0].Kind != NotifyWaiting || !slices.Equal(n[0].Rules, []string{want}) {
		t.Errorf("notifications: %+v", n)
	}
}

func TestSwitchingModeKeepsActiveRules(t *testing.T) {
	x := newFixture(t, AppConfig{Mode: ModeAuto})
	x.sync()
	x.now = x.now.Add(30 * day)
	x.sync()
	x.wantState(KindUnknownField, "", StateActive)
	x.engine(x.store, AppConfig{Mode: ModeApprove, Headroom: -1})
	x.sync()
	x.wantState(KindUnknownField, "", StateActive)
}

func TestRejectAndRetire(t *testing.T) {
	x := newFixture(t, AppConfig{Mode: ModeAuto})
	x.sync()
	r := x.rule(KindLimits, "quantity")
	if _, err := x.Reject("shop", r.ID, r.Version, Decider{}); err != nil {
		t.Fatal(err)
	}
	x.now = x.now.Add(30 * day)
	x.sync()
	x.wantState(KindLimits, "quantity", StateRejected)

	// It returns with another condition, but no longer activates itself.
	x.f.snap.Endpoints[0].Fields[1].Max = ptr(60.0)
	x.sync()
	x.now = x.now.Add(30 * day)
	x.sync()
	x.wantState(KindLimits, "quantity", StateProposed)

	r = x.approve(KindLimits, "quantity")
	if _, err := x.Retire("shop", r.ID, r.Version, Decider{}); err != nil {
		t.Fatal(err)
	}
	x.sync()
	x.wantState(KindLimits, "quantity", StateRetired)
	x.wantStatus("POST", "/orders/1?quantity=99", 200)

	// A rejected change does not come back, and the rule stays.
	x.approve(KindUnknownPath, "")
	x.f.snap.Endpoints = append(x.f.snap.Endpoints, MapEndpoint{Endpoint: Endpoint{"GET", "/new"}, LearnedSince: x.now})
	x.sync()
	r = x.rule(KindUnknownPath, "")
	if r.Pending == nil {
		t.Fatal("no pending change for the new path")
	}
	if _, err := x.Reject("shop", r.ID, r.Version, Decider{}); err != nil {
		t.Fatal(err)
	}
	x.sync()
	if r := x.wantState(KindUnknownPath, "", StateActive); r.Pending != nil {
		t.Error("the rejected change came back")
	}
	x.wantStatus("GET", "/new", 403)
}

func TestUpdatePausesAndRelearns(t *testing.T) {
	x := newFixture(t, AppConfig{})
	x.f.snap.Endpoints = append(x.f.snap.Endpoints, MapEndpoint{Endpoint: Endpoint{"GET", "/other"}, LearnedSince: start, Sources: 50})
	x.sync()
	x.approve(KindAccess, "")
	x.approve(KindType, "id")
	x.approve(KindType, "quantity")
	x.approve(KindLimits, "quantity")
	x.approve(KindLimits, "note")

	x.now = x.now.Add(10 * day)
	order := Endpoint{"POST", "/orders/7"}
	x.update(AppChange{Endpoint: Endpoint{Path: "/other"}})
	x.wantState(KindLimits, "quantity", StateActive)
	x.update(AppChange{Endpoint: order}, AppChange{Endpoint: Endpoint{Path: "/admin"}})
	x.wantState(KindLimits, "quantity", StatePaused)
	x.wantState(KindAccess, "", StateActive)
	x.wantStatus("GET", "/admin", 403)
	x.wantStatus("POST", "/orders/1?quantity=51", 200)
	if r := x.rule(KindLimits, "quantity"); r.Trial.Hits != 1 {
		t.Errorf("a paused rule should count what it would block: %+v", r.Trial)
	}
	if n := x.Notifications(); len(n) != 1 || n[0].Kind != NotifyPaused || len(n[0].Rules) != 4 {
		t.Errorf("notifications: %+v", n)
	}

	// The old evidence does not count.
	x.now = x.now.Add(day)
	x.sync()
	x.wantState(KindLimits, "quantity", StatePaused)

	updated := x.now
	relearned := orders(updated)
	relearned.Fields[0].Types = []string{TypeInteger, "uuid"} // looser
	relearned.Fields[1].Max = ptr(20.0)                       // tighter
	x.f.snap.Endpoints[0] = relearned
	x.sync()
	x.wantState(KindLimits, "quantity", StatePaused)
	x.now = x.now.Add(day)
	x.sync()

	if r := x.wantState(KindLimits, "note", StateActive); r.Pending != nil { // unchanged
		t.Errorf("unchanged rule has a pending change: %+v", r.Pending)
	}
	if r := x.wantState(KindLimits, "quantity", StateActive); r.Pending == nil || r.Pending.Loosens {
		t.Errorf("tighter: %+v", r.Pending)
	}
	x.wantStatus("POST", "/orders/1?quantity=30", 200)
	x.wantStatus("POST", "/orders/1?quantity=51", 403)
	if r := x.wantState(KindType, "id", StatePaused); r.Pending == nil || !r.Pending.Loosens {
		t.Errorf("looser: %+v", r.Pending)
	}

	// The looser one is still paused after a week, and that is said once.
	x.now = x.now.Add(7 * day)
	x.sync()
	x.sync()
	if n := x.Notifications(); len(n) != 2 || n[1].Kind != NotifyStillPaused || len(n[1].Rules) != 1 {
		t.Errorf("notifications: %+v", n)
	}
	x.approve(KindType, "id")
	x.wantState(KindType, "id", StateActive)
}

func TestWhatPausesRules(t *testing.T) {
	for _, c := range []struct {
		name   string
		change AppChange
		want   State
	}{
		{"new scripts", AppChange{Endpoint: Endpoint{Path: "/orders/1"}, Parts: []string{PartAssets, PartSoftware}}, StateActive},
		{"other status", AppChange{Endpoint: Endpoint{Path: "/orders/1"}, Parts: []string{PartAssets, "status"}}, StatePaused},
		{"form sent to the endpoint", AppChange{Endpoint: Endpoint{Path: "/cart"}, Parts: []string{PartForms}, Forms: []Endpoint{{"POST", "/orders/{id}"}}}, StatePaused},
		{"form sent elsewhere", AppChange{Endpoint: Endpoint{Path: "/orders/1"}, Parts: []string{PartForms}, Forms: []Endpoint{{"POST", "/search"}}}, StateActive},
		{"other method", AppChange{Endpoint: Endpoint{"GET", "/orders/1"}}, StateActive},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newFixture(t, AppConfig{})
			x.sync()
			x.approve(KindUnknownField, "")
			x.now = x.now.Add(day)
			x.update(c.change)
			x.wantState(KindUnknownField, "", c.want)
		})
	}

	x := newFixture(t, AppConfig{})
	if err := x.AppUpdated(Update{App: "shop", Source: "visitor"}); err == nil {
		t.Error("an update from visitor traffic was accepted")
	}
}

func withCookie(e MapEndpoint, name string, f MapField) MapEndpoint {
	f.FieldRef = FieldRef{InCookie, name}
	f.SteadyFor, f.Sources = 100, 50
	e.Fields = append(slices.Clone(e.Fields), f)
	return e
}

func TestCookieRulesCoverTheApp(t *testing.T) {
	x := newFixture(t, AppConfig{Headroom: 0.5})
	other := MapEndpoint{Endpoint: Endpoint{"GET", "/other"}, LearnedSince: start, Sources: 50}
	plain := MapEndpoint{Endpoint: Endpoint{"GET", "/plain"}, LearnedSince: start, Sources: 50}
	x.f.snap.Endpoints = []MapEndpoint{
		withCookie(orders(start), "session", MapField{Types: []string{TypeString}, MaxLength: ptr(4)}),
		withCookie(other, "session", MapField{Types: []string{"uuid"}, MaxLength: ptr(8)}),
		plain,
	}
	x.sync()
	rules, _ := x.Rules("shop")
	if n := len(slices.DeleteFunc(rules, func(r Rule) bool { return r.field().Name != "session" })); n != 1 {
		t.Fatalf("%d rules for one cookie, want one length limit and no type rule", n)
	}
	r := x.approve(KindLimits, "session")
	if *r.Condition.MaxLength != 12 || r.Explanation != `The cookie "session" must be no longer than 12 characters.` {
		t.Errorf("rule: %s", r.Explanation)
	}

	// The fake parser does not read cookies.
	for _, target := range []string{"/other", "/never/seen"} {
		req := parse(httptest.NewRequest("GET", target, nil))
		req.Fields = append(req.Fields, FieldValue{InCookie, "session", value(strings.Repeat("a", 13))})
		req.Incomplete = true // the body has nothing to do with cookies
		normal := req
		normal.Fields = []FieldValue{{InCookie, "session", value("abc")}}
		blocked := false
		for it := range (*x.store.sets.Load())["shop"].enforced.lookup(req.Path) {
			if it.kind != KindLimits {
				continue
			}
			blocked = blocked || it.matcher.evaluate(&req) == Violates
			if v := it.matcher.evaluate(&normal); v != Allowed {
				t.Errorf("a normal cookie on a large request to %s: %s", target, v)
			}
		}
		if !blocked {
			t.Errorf("a long cookie got through to %s", target)
		}
	}

	x.now = x.now.Add(day)
	x.update(AppChange{Endpoint: plain.Endpoint})
	x.wantState(KindLimits, "session", StateActive)
	x.update(AppChange{Endpoint: other.Endpoint})
	x.wantState(KindLimits, "session", StatePaused)
	x.f.snap.Endpoints[1].LearnedSince = x.now
	x.now = x.now.Add(day)
	x.sync()
	x.wantState(KindLimits, "session", StateActive)
}

func TestAppRulesDoNotHideOtherSpellings(t *testing.T) {
	x := newFixture(t, AppConfig{})
	x.f.snap.Endpoints[0] = withCookie(x.f.snap.Endpoints[0], "session", MapField{Types: []string{TypeInteger}})
	x.sync()
	x.approve(KindType, "session")
	x.approve(KindUnknownField, "")
	req := parse(httptest.NewRequest("POST", "/ORDERS/1?role=admin", nil))
	req.Fields = append(req.Fields, FieldValue{InCookie, "session", value("1")})
	seen := map[Kind]Verdict{}
	set := (*x.store.sets.Load())["shop"]
	set.enforced.each(&req, func(it *item, v Verdict, _ error) bool {
		if _, again := seen[it.kind]; again {
			t.Errorf("the %s rule was tried twice", it.kind)
		}
		seen[it.kind] = v
		return true
	})
	if seen[KindType] != Allowed || seen[KindUnknownField] != Violates {
		t.Errorf("verdicts: %v", seen)
	}
}

func TestLimitsWaitUntilSteady(t *testing.T) {
	x := newFixture(t, AppConfig{Headroom: 0.5})
	quantity := &x.f.snap.Endpoints[0].Fields[1]
	quantity.SteadyFor = 19
	x.sync()
	rules, _ := x.Rules("shop")
	for _, r := range rules {
		if r.Kind == KindLimits && r.field().Name == "quantity" {
			t.Fatal("a range that still grows was proposed")
		}
	}
	quantity.SteadyFor = 20
	x.sync()
	x.wantState(KindLimits, "quantity", StateProposed)

	// Growing within the headroom changes nothing. Beyond it, the range is not
	// known after all.
	quantity.SteadyFor, quantity.Max = 0, ptr(70.0)
	x.sync()
	x.wantState(KindLimits, "quantity", StateProposed)
	quantity.Max = ptr(90.0)
	x.sync()
	x.wantState(KindLimits, "quantity", StateRetired)
	quantity.SteadyFor = 50
	x.sync()
	r := x.wantState(KindLimits, "quantity", StateProposed)
	if *r.Condition.Max != 135 {
		t.Errorf("max = %v", *r.Condition.Max)
	}

	// The same goes for a change to an enforced rule.
	x.approve(KindLimits, "quantity")
	quantity.SteadyFor, quantity.Max = 0, ptr(200.0)
	x.sync()
	if r := x.wantState(KindLimits, "quantity", StateActive); r.Pending != nil {
		t.Errorf("a change was proposed too early: %+v", r.Pending)
	}
}

func TestProposalsFollowTheMap(t *testing.T) {
	x := newFixture(t, AppConfig{})
	x.sync()
	x.approve(KindUnknownField, "")
	saved := x.f.snap
	x.f.snap = Snapshot{}
	x.sync()
	x.wantState(KindLimits, "quantity", StateRetired)
	x.wantState(KindUnknownField, "", StateActive)
	x.wantState(KindAccess, "", StateProposed)
	x.f.snap = saved
	x.sync()
	x.wantState(KindLimits, "quantity", StateProposed)
}

func TestDecidingOnSeveral(t *testing.T) {
	x := newFixture(t, AppConfig{})
	x.sync()
	a, b, c := x.rule(KindLimits, "quantity"), x.rule(KindLimits, "note"), x.rule(KindUnknownField, "")
	by := Decider{Client: "soc", Actor: "Bo"}
	out, err := x.ApproveAll("shop", []Choice{{a.ID, a.Version}, {b.ID, b.Version + 1}, {"r_none", 1}, {c.ID, c.Version}}, by)
	if err != nil {
		t.Fatal(err)
	}
	if out[0].Err != nil || !errors.Is(out[1].Err, ErrOutdated) || !errors.Is(out[2].Err, ErrNotFound) || out[3].Err != nil {
		t.Errorf("outcomes: %v %v %v %v", out[0].Err, out[1].Err, out[2].Err, out[3].Err)
	}
	x.wantState(KindLimits, "quantity", StateActive)
	if h := x.rule(KindLimits, "quantity").History; h[0].Decider != (Decider{}) || h[len(h)-1].Decider != by {
		t.Errorf("history = %+v", h)
	}
	x.wantState(KindLimits, "note", StateProposed)
	x.wantState(KindUnknownField, "", StateActive)
	if out, err = x.RejectAll("shop", []Choice{{b.ID, b.Version}}, Decider{}); err != nil || out[0].Rule.State != StateRejected {
		t.Errorf("reject: %+v, %v", out, err)
	}
}

func TestReplay(t *testing.T) {
	x := newFixture(t, AppConfig{})
	x.sync()
	x.f.examples = nil
	for i, q := range []string{"1", "51", "52", "53"} {
		x.f.examples = append(x.f.examples, Example{
			ID: "x" + q, Time: start.Add(time.Duration(i) * time.Hour), Source: "s" + strconv.Itoa(i/2),
			Request: parse(httptest.NewRequest("POST", "/orders/1?quantity="+q, nil)),
		})
	}
	x.f.examples[3].Request.Fields[0].Masked = true
	got, err := x.Replay(context.Background(), "shop", x.rule(KindLimits, "quantity").ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Evaluated != 3 || got.WouldBlock != 2 || got.Undetermined != 1 || got.Sources != 2 ||
		!slices.Equal(got.Examples, []string{"x51", "x52"}) || !got.From.Equal(start) || !got.To.Equal(start.Add(3*time.Hour)) {
		t.Errorf("report: %+v", got)
	}
}

func TestFailures(t *testing.T) {
	x := newFixture(t, AppConfig{})
	x.sync()
	x.approve(KindUnknownField, "")
	x.f.parseErr = errors.New("odd path")
	x.wantStatus("POST", "/orders/1?isAdmin=1", 200)
	x.f.parseErr, x.f.panics = nil, true
	x.wantStatus("POST", "/orders/1", 200)
	x.f.panics = false

	x.approve(KindAccess, "")
	x.f.parseErr = errors.New("odd path")
	x.wantStatus("GET", "/", 403)
	x.f.parseErr = nil
	if got := x.send("GET", "/admin", "not an address").Code; got != 403 {
		t.Errorf("an unknown client reached /admin: %d", got)
	}
	if got := x.send("GET", "/admin", "10.0.0.1:1").Code; got != 200 {
		t.Errorf("an allowed client got %d", got)
	}

	// A rule without a matcher panics when it is evaluated.
	set := (*x.store.sets.Load())["shop"]
	for _, items := range set.enforced.byLength {
		items[0].matcher = nil
	}
	x.wantStatus("POST", "/orders/1?isAdmin=1", 200)
	set.access[0].matcher = nil
	x.wantStatus("GET", "/", 403)
}

func TestStateSurvivesRestart(t *testing.T) {
	x := newFixture(t, AppConfig{})
	x.sync()
	x.approve(KindLimits, "quantity")
	x.wantStatus("POST", "/orders/1?quantity=51", 403)
	x.wantStatus("POST", "/orders/x", 200)
	x.now = x.now.Add(day)
	x.update(AppChange{Endpoint: Endpoint{Path: "/nowhere"}}) // no effect on rules
	if err := x.Close(); err != nil {
		t.Fatal(err)
	}
	before, _ := x.Rules("shop")
	x.open(AppConfig{Headroom: -1})
	after, _ := x.Rules("shop")
	if len(before) != len(after) {
		t.Fatalf("%d rules became %d", len(before), len(after))
	}
	if r := x.wantState(KindLimits, "quantity", StateActive); r.Blocked != 1 || len(r.History) != 2 {
		t.Errorf("lost details: %+v", r)
	}
	if r := x.rule(KindType, "id"); r.Trial.Hits != 1 {
		t.Errorf("lost the shadow hit: %+v", r.Trial)
	}
	x.wantStatus("POST", "/orders/1?quantity=51", 403)

	path := filepath.Join(x.dir, stateFile)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"empty":         {},
		"cut off":       good[:len(good)/2],
		"empty object":  []byte("{}"),
		"no rules":      []byte(`{"version":1}`),
		"trailing data": append(slices.Clone(good), "x"...),
		"unknown state": bytes.Replace(good, []byte(`"state": "active"`), []byte(`"state": "on"`), 1),
		"altered path":  bytes.ReplaceAll(good, []byte("/orders/"), []byte("/others/")),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenStore(x.dir); err == nil {
			t.Errorf("a corrupt file was accepted: %s", name)
		}
	}
}

func TestFailedSaveChangesNothing(t *testing.T) {
	x := newFixture(t, AppConfig{})
	x.sync()
	r := x.rule(KindLimits, "quantity")
	x.store.dir = filepath.Join(x.dir, "missing")
	if _, err := x.Approve("shop", r.ID, r.Version, Decider{}); err == nil {
		t.Fatal("approved without saving")
	}
	x.wantState(KindLimits, "quantity", StateProposed)
	x.wantStatus("POST", "/orders/1?quantity=51", 200)
}

func TestReloadAndConcurrentRequests(t *testing.T) {
	f := &fakes{snap: Snapshot{Endpoints: []MapEndpoint{orders(start)}}, findings: []Finding{{Path: "/admin", Sensitive: true}}}
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	build := func(max float64) *Engine {
		f.mu.Lock()
		e := orders(start)
		e.Fields[1].Max = &max
		f.snap = Snapshot{Endpoints: []MapEndpoint{e}}
		f.mu.Unlock()
		e2, err := New(store, Config{Interval: time.Millisecond, Apps: map[string]AppConfig{"shop": {Headroom: -1}}},
			Sources{f, f, f, f}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		return e2
	}
	engine := build(50)
	if err := engine.Sync(context.Background(), "shop"); err != nil {
		t.Fatal(err)
	}
	approveAll := func(e *Engine) {
		rules, _ := e.Rules("shop")
		for _, r := range rules {
			// The background sync may have got in between.
			if _, err := e.Approve("shop", r.ID, r.Version, Decider{}); err != nil && !errors.Is(err, ErrState) && !errors.Is(err, ErrOutdated) {
				t.Error(err)
			}
		}
	}
	approveAll(engine)

	h, err := engine.Middleware("shop", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				for target, want := range map[string]int{"/orders/1?quantity=5": 200, "/admin": 403} {
					w := httptest.NewRecorder()
					h.ServeHTTP(w, httptest.NewRequest("POST", target, nil))
					if w.Code != want {
						t.Errorf("%s gave %d, want %d", target, w.Code, want)
						return
					}
				}
			}
		})
	}
	engine.Start()
	for i := range 20 {
		next := build(float64(51 + i))
		next.Start()
		if err := engine.Close(); err != nil {
			t.Error(err)
		}
		engine = next
		approveAll(engine)
		if err := engine.AppUpdated(Update{App: "shop", Source: UpdateFromDeploy, Changes: []AppChange{{Endpoint: Endpoint{Path: "/orders/1"}}}}); err != nil {
			t.Error(err)
		}
	}
	close(stop)
	wg.Wait()
	if err := engine.Close(); err != nil {
		t.Error(err)
	}
}

func TestTemplatesWithASuffix(t *testing.T) {
	path := func(s string) []Value {
		var out []Value
		for _, seg := range strings.Split(strings.TrimPrefix(s, "/"), "/") {
			out = append(out, Value{Text: seg})
		}
		return out
	}
	p := parsePattern("/static/{file}.js")
	for in, want := range map[string]tri{
		"/static/app.js": yes, "/static/app.php": no, "/other/app.js": no, "/static/{file}.js": yes,
	} {
		if got := p.match(path(in), false); got != want {
			t.Errorf("match(%s) = %v, want %v", in, got, want)
		}
	}
	if got := p.match([]Value{{Text: "static"}, {Masked: true}}, false); got != maybe {
		t.Errorf("a masked file name gave %v", got)
	}
	any, literal := parsePattern("/static/{name}"), parsePattern("/static/app.js")
	if !any.yieldsTo(p) || p.yieldsTo(any) || !p.yieldsTo(literal) || literal.yieldsTo(p) {
		t.Error("the more specific template does not win")
	}
	if p.yieldsTo(parsePattern("/static/{file}.css")) {
		t.Error("templates with different suffixes overlap")
	}
	if p.key() == any.key() {
		t.Error("the suffix is not part of the key")
	}
}
