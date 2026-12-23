package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/blocklist"
	"github.com/clbi/SelfImprovingWAF/internal/events"
)

const testToken = "0123456789abcdef0123456789abcdef"

var t0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

// fake implements every dependency for one app, "shop".
type fake struct {
	rules    []Rule
	examples []Example
	since    time.Time
	deleted  []string
	deploys  []string
	scanErr  error
	scanCtx  context.Context
	err      error // returned by Map and Notifications
}

func (f *fake) Apps() []App {
	return []App{{Name: "shop", Domains: []string{"shop.example"}, ApprovalMode: "approve"}}
}

func (f *fake) Map(context.Context, string) (AppMap, error) {
	one, fifty, length := 1.0, 50.0, 20
	return AppMap{App: "shop", UpdatedAt: t0, Endpoints: []Endpoint{
		{Method: "POST", Path: "/orders", Requests: 9, Sources: 3, FirstSeen: t0, LastSeen: t0, Statuses: []int{201, 400},
			Fields: []Field{
				{In: "body", Name: "quantity", Type: "integer", Required: true, Min: &one, Max: &fifty, Sources: 3},
				{In: "body", Name: "a|b`<script>\n# x", Type: "text", MaxLength: &length},
			}},
		{Method: "GET", Path: "/"},
	}}, f.err
}

func (f *fake) WriteMarkdown(_ context.Context, app string, w io.Writer) error {
	_, err := io.WriteString(w, "# Map of "+app+"\n")
	return err
}

func (f *fake) Changes(_ context.Context, _ string, since time.Time) ([]MapChange, error) {
	f.since = since
	return []MapChange{{ID: "c1", Time: t0, Endpoint: "GET /", Kind: "added"}}, nil
}

func (f *fake) Examples(_ context.Context, _, endpoint string) ([]Example, error) {
	var out []Example
	for _, e := range f.examples {
		if endpoint == "" || e.Endpoint == endpoint {
			out = append(out, e)
		}
	}
	return out, nil
}

func (f *fake) DeleteExamples(_ context.Context, _, endpoint string) (int, error) {
	f.deleted = append(f.deleted, endpoint)
	return 2, nil
}

func (f *fake) Rules(context.Context, string) ([]Rule, error) { return f.rules, nil }

func (f *fake) Replay(_ context.Context, _, id string) (ReplayReport, error) {
	if _, err := f.find(id); err != nil {
		return ReplayReport{}, err
	}
	return ReplayReport{Evaluated: 10, WouldBlock: 1, Undetermined: 2, Sources: 1}, nil
}

func (f *fake) find(id string) (*Rule, error) {
	for i := range f.rules {
		if f.rules[i].ID == id {
			return &f.rules[i], nil
		}
	}
	return nil, ErrNotFound
}

func (f *fake) decide(id string, version int64, state string, by Decider) (Rule, error) {
	r, err := f.find(id)
	if err != nil {
		return Rule{}, err
	}
	if r.Version != version {
		return Rule{}, ErrRuleChanged
	}
	if r.State == state {
		return Rule{}, ErrRuleState
	}
	r.State = state
	r.Version++
	r.History = append(r.History, RuleEvent{Version: r.Version, State: state, By: "person", Decider: by})
	return *r, nil
}

func (f *fake) Approve(_ context.Context, _, id string, v int64, by Decider) (Rule, error) {
	return f.decide(id, v, "active", by)
}
func (f *fake) Reject(_ context.Context, _, id string, v int64, by Decider) (Rule, error) {
	return f.decide(id, v, "rejected", by)
}
func (f *fake) Retire(_ context.Context, _, id string, v int64, by Decider) (Rule, error) {
	return f.decide(id, v, "retired", by)
}

func (f *fake) decideAll(choices []RuleChoice, state string, by Decider) ([]RuleOutcome, error) {
	var out []RuleOutcome
	for _, c := range choices {
		r, err := f.decide(c.ID, c.Version, state, by)
		out = append(out, RuleOutcome{r, err})
	}
	return out, nil
}

func (f *fake) ApproveAll(_ context.Context, _ string, choices []RuleChoice, by Decider) ([]RuleOutcome, error) {
	return f.decideAll(choices, "active", by)
}

func (f *fake) RejectAll(_ context.Context, _ string, choices []RuleChoice, by Decider) ([]RuleOutcome, error) {
	return f.decideAll(choices, "rejected", by)
}

func (f *fake) Findings(context.Context, string) ([]Finding, error) {
	return []Finding{{ID: "f1", Time: t0, Kind: "open_admin", Endpoint: "GET /admin", Status: 200}}, nil
}

func (f *fake) StartScan(ctx context.Context, _ string) error {
	f.scanCtx = ctx
	return f.scanErr
}

func (f *fake) EndpointsChanged(_ context.Context, _ string, endpoints []string) error {
	f.deploys = append(f.deploys, "changed "+strings.Join(endpoints, ","))
	return nil
}

func (f *fake) AppUpdated(app string) error {
	f.deploys = append(f.deploys, "updated "+app)
	return nil
}

func (f *fake) Notifications(context.Context) ([]Notification, error) {
	return []Notification{{ID: "n1", Time: t0, App: "shop", Kind: "rule_paused"}}, f.err
}

type fixture struct {
	*fake
	t       *testing.T
	handler http.Handler
	config  *ConfigFile
	running string // the configuration that Apply last accepted
	log     bytes.Buffer

	localAddr net.Addr // the address that requests arrive on
}

const initialConfig = `{"valid":true,"n":1}`

func depsOf(t *testing.T, f *fake, c *ConfigFile) Deps {
	t.Helper()
	blocks, err := blocklist.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return Deps{Apps: f, Map: f, Examples: f, Rules: f, Scanner: f, Deploys: f, Notifications: f, Events: events.NewLog(), Blocks: blocks, TrustedProxies: testProxies, Config: c}
}

func setup(t *testing.T, cfg Config) *fixture {
	t.Helper()
	fx := &fixture{t: t, running: initialConfig, fake: &fake{
		rules: []Rule{
			{ID: "r2", Version: 3, State: "proposed"},
			{ID: "r1", Version: 1, State: "active"},
			{ID: "r3", Version: 1, State: "proposed"},
		},
		examples: []Example{
			{ID: "e1", Time: t0, Endpoint: "GET /", Fields: []ExampleField{{In: "query", Name: "q", Value: "shoes"}}},
			{ID: "e2", Time: t0.Add(time.Hour), Endpoint: "POST /orders",
				Fields: []ExampleField{{In: "body", Name: "card", Value: "leaked-secret", Masked: true}}},
		},
	}}
	fx.config = &ConfigFile{
		Path: filepath.Join(t.TempDir(), "waf.json"),
		Validate: func(b []byte) error {
			if !bytes.Contains(b, []byte(`"valid"`)) {
				return errors.New("valid is missing")
			}
			return nil
		},
		Apply: func(_ context.Context, b []byte) error {
			if bytes.Contains(b, []byte("unstartable")) {
				return errors.New("port in use")
			}
			fx.running = string(b)
			return nil
		},
	}
	if err := os.WriteFile(fx.config.Path, []byte(initialConfig), 0o640); err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, depsOf(t, fx.fake, fx.config), slog.New(slog.NewTextHandler(&fx.log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	fx.handler = s
	fx.localAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9180}
	return fx
}

// do sends a request with a JSON content type. headers are name, value pairs.
func (fx *fixture) do(method, target, body string, headers ...string) *httptest.ResponseRecorder {
	fx.t.Helper()
	ctx := context.WithValue(fx.t.Context(), http.LocalAddrContextKey, fx.localAddr)
	r := httptest.NewRequestWithContext(ctx, method, target, strings.NewReader(body))
	r.Host = "localhost:9180"
	r.Header.Set("Content-Type", "application/json")
	for i := 0; i < len(headers); i += 2 {
		if headers[i] == "Host" {
			r.Host = headers[i+1]
		} else {
			r.Header.Set(headers[i], headers[i+1])
		}
	}
	w := httptest.NewRecorder()
	fx.handler.ServeHTTP(w, r)
	return w
}

// want checks the status and, for errors, the code.
func want(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var body struct {
		Error struct{ Code, Message string }
	}
	json.Unmarshal(w.Body.Bytes(), &body)
	if w.Code != status || body.Error.Code != code {
		t.Fatalf("got %d %q, want %d %q; body: %s", w.Code, body.Error.Code, status, code, w.Body)
	}
	if code != "" && body.Error.Message == "" {
		t.Error("the error has no message")
	}
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("%v in %s", err, w.Body)
	}
	return v
}

func TestEndpoints(t *testing.T) {
	const version = `{"version":3}`
	tests := []struct {
		method, target, body string
		status               int
		code                 string
	}{
		{"GET", "/v1/status", "", 200, ""},
		{"HEAD", "/v1/status", "", 200, ""},
		{"GET", "/v1/status?x=1", "", 400, "invalid_query"},

		{"GET", "/v1/apps/shop/map", "", 200, ""},
		{"GET", "/v1/apps/shop/map?x=1", "", 400, "invalid_query"},
		{"GET", "/v1/apps/shop/map/changes", "", 200, ""},
		{"GET", "/v1/apps/shop/map/changes?since=2026-01-01T00:00:00Z", "", 200, ""},
		{"GET", "/v1/apps/shop/map/changes?since=yesterday", "", 400, "invalid_query"},

		{"GET", "/v1/apps/shop/examples", "", 200, ""},
		{"GET", "/v1/apps/shop/examples?endpoint=orders", "", 400, "invalid_endpoint"},
		{"GET", "/v1/apps/shop/examples?limit=0", "", 400, "invalid_query"},
		{"GET", "/v1/apps/shop/examples?limit=1001", "", 400, "invalid_query"},
		{"GET", "/v1/apps/shop/examples?cursor=!", "", 400, "invalid_query"},
		{"DELETE", "/v1/apps/shop/examples", "", 200, ""},
		{"DELETE", "/v1/apps/shop/examples?endpoint=orders", "", 400, "invalid_endpoint"},

		{"GET", "/v1/apps/shop/rules", "", 200, ""},
		{"GET", "/v1/apps/shop/rules?state=proposed", "", 200, ""},
		{"GET", "/v1/apps/shop/rules?state=odd", "", 400, "invalid_query"},
		{"GET", "/v1/apps/shop/rules?pending=true", "", 200, ""},
		{"GET", "/v1/apps/shop/rules?pending=1", "", 400, "invalid_query"},
		{"GET", "/v1/apps/shop/rules?pending=", "", 400, "invalid_query"},
		{"GET", "/v1/apps/shop/rules/r2", "", 200, ""},
		{"GET", "/v1/apps/shop/rules/r2?x=1", "", 400, "invalid_query"},
		{"GET", "/v1/apps/shop/rules/nope", "", 404, "not_found"},
		{"GET", "/v1/apps/nope/rules/r2", "", 404, "unknown_app"},
		{"POST", "/v1/apps/shop/rules/r2/replay", "", 200, ""},
		{"POST", "/v1/apps/shop/rules/r2/replay", `{"x":1}`, 400, "invalid_body"},
		{"POST", "/v1/apps/shop/rules/nope/replay", "", 404, "not_found"},
		{"POST", "/v1/apps/shop/rules/r2/approve", version, 200, ""},
		{"POST", "/v1/apps/shop/rules/r2/approve", `{"version":3,"actor":"a\nb"}`, 400, "invalid_body"},
		{"POST", "/v1/apps/shop/rules/approve", `{"rules":[{"id":"r2","version":3}],"actor":"` + strings.Repeat("a", 201) + `"}`, 400, "invalid_body"},
		{"POST", "/v1/apps/shop/rules/r2/approve", "", 400, "invalid_body"},
		{"POST", "/v1/apps/shop/rules/r2/approve", `{"version":3} {}`, 400, "invalid_body"},
		{"POST", "/v1/apps/shop/rules/r2/approve", "null", 400, "invalid_body"},
		{"POST", "/v1/apps/shop/rules/nope/approve", version, 404, "not_found"},
		{"POST", "/v1/apps/shop/rules/approve", `{"rules":[{"id":"r2","version":3}]}`, 200, ""},
		{"POST", "/v1/apps/shop/rules/reject", `{"rules":[{"id":"r2","version":3}]}`, 200, ""},
		{"POST", "/v1/apps/shop/rules/approve", `{"rules":[]}`, 400, "invalid_body"},
		{"POST", "/v1/apps/shop/rules/approve", `{"rules":[{"id":"r2"}]}`, 400, "invalid_body"},
		{"POST", "/v1/apps/shop/rules/approve", `{"rules":[{"id":"r2","version":3},{"id":"r2","version":3}]}`, 400, "invalid_body"},
		{"POST", "/v1/apps/shop/rules/r1/approve", `{"version":1}`, 409, "invalid_state"},
		{"POST", "/v1/apps/shop/rules/r2/reject", version, 200, ""},
		{"POST", "/v1/apps/shop/rules/r2/reject", "{", 400, "invalid_body"},
		{"POST", "/v1/apps/shop/rules/r2/retire", version, 200, ""},
		{"POST", "/v1/apps/shop/rules/r2/retire", `{"version":"3"}`, 400, "invalid_body"},

		{"GET", "/v1/apps/shop/findings", "", 200, ""},
		{"GET", "/v1/apps/shop/findings?limit=x", "", 400, "invalid_query"},
		{"POST", "/v1/apps/shop/scan", "", 202, ""},
		{"POST", "/v1/apps/shop/scan", `{"x":1}`, 400, "invalid_body"},
		{"POST", "/v1/apps/shop/deployed", "", 202, ""},
		{"POST", "/v1/apps/shop/deployed", `{"endpoints":["GET /a"]}`, 202, ""},
		{"POST", "/v1/apps/shop/deployed", `{"endpoints":["/a"]}`, 400, "invalid_endpoint"},
		{"POST", "/v1/apps/shop/deployed", `{"endpoint":"GET /a"}`, 400, "invalid_body"},

		{"GET", "/v1/notifications", "", 200, ""},
		{"GET", "/v1/notifications?limit=-1", "", 400, "invalid_query"},
		{"GET", "/v1/config", "", 200, ""},
		{"GET", "/v1/config?x=1", "", 400, "invalid_query"},

		{"GET", "/", "", 404, "not_found"},
		{"GET", "/v1/nope", "", 404, "not_found"},
		{"DELETE", "/v1/status", "", 405, "method_not_allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.target+" "+tt.body, func(t *testing.T) {
			want(t, setup(t, Config{}).do(tt.method, tt.target, tt.body), tt.status, tt.code)
		})
	}
}

func TestUnknownApp(t *testing.T) {
	fx := setup(t, Config{})
	for _, e := range []string{
		"GET map", "GET map/changes", "GET examples", "DELETE examples", "GET rules",
		"POST rules/r2/replay", "POST rules/r2/approve", "POST rules/r2/reject", "POST rules/r2/retire", "POST rules/approve", "POST rules/reject",
		"GET findings", "POST scan", "POST deployed",
	} {
		method, path, _ := strings.Cut(e, " ")
		t.Run(e, func(t *testing.T) {
			want(t, fx.do(method, "/v1/apps/nope/"+path, `{"version":3}`), 404, "unknown_app")
		})
	}
	if len(fx.deleted) > 0 || len(fx.deploys) > 0 || fx.scanCtx != nil {
		t.Error("a request for an unknown app had an effect")
	}
}

func TestStartRequiresTokenOutsideLoopback(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"default", Config{}, true},
		{"localhost", Config{Listen: "localhost:9180"}, true},
		{"IPv6 loopback", Config{Listen: "[::1]:9180"}, true},
		{"all addresses", Config{Listen: "0.0.0.0:9180"}, false},
		{"no host", Config{Listen: ":9180"}, false},
		{"IPv6 all addresses", Config{Listen: "[::]:9180"}, false},
		{"private address", Config{Listen: "10.0.0.1:9180"}, false},
		{"host name", Config{Listen: "waf.internal:9180"}, false},
		{"token", Config{Listen: ":9180", Token: testToken}, true},
		{"short token", Config{Listen: ":9180", Token: testToken[1:]}, false},
		{"short token on loopback", Config{Token: "short"}, false},
		{"token with a space", Config{Token: testToken + " x"}, false},
		{"no port", Config{Listen: "127.0.0.1"}, false},
		{"wildcard host", Config{AllowedHosts: []string{"*"}}, false},
		{"allowed host with port", Config{AllowedHosts: []string{"a.example:80"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(tt.cfg, depsOf(t, &fake{}, &ConfigFile{}), slog.New(slog.DiscardHandler))
			if (err == nil) != tt.ok {
				t.Errorf("err = %v, want ok = %v", err, tt.ok)
			}
			if err != nil && strings.Contains(err.Error(), testToken[1:]) {
				t.Error("the error contains the token")
			}
		})
	}
}

func TestWithoutTokenOnlyLoopbackConnections(t *testing.T) {
	fx := setup(t, Config{})
	fx.localAddr = &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 9180}
	want(t, fx.do("GET", "/v1/status", ""), 403, "token_required")
	fx.localAddr = nil
	want(t, fx.do("GET", "/v1/status", ""), 403, "token_required")
}

func TestMissingDependency(t *testing.T) {
	deps := depsOf(t, &fake{}, &ConfigFile{})
	deps.Rules = nil
	if _, err := New(Config{}, deps, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("New accepted a missing dependency")
	}
}

func TestAccess(t *testing.T) {
	fx := setup(t, Config{Listen: ":9180", Token: testToken, AllowedHosts: []string{"WAF.internal", "fd00::1"}})
	const bearer = "Bearer " + testToken
	tests := []struct {
		name    string
		headers []string
		status  int
		code    string
	}{
		{"right token", []string{"Authorization", bearer}, 200, ""},
		{"no token", nil, 401, "unauthorized"},
		{"wrong token", []string{"Authorization", "Bearer x" + testToken[1:]}, 401, "unauthorized"},
		{"longer token", []string{"Authorization", bearer + "x"}, 401, "unauthorized"},
		{"wrong scheme", []string{"Authorization", "Basic " + testToken}, 401, "unauthorized"},
		{"allowed host", []string{"Authorization", bearer, "Host", "waf.INTERNAL.:9180"}, 200, ""},
		{"allowed IPv6 host", []string{"Authorization", bearer, "Host", "[fd00:0::1]"}, 200, ""},
		{"unknown host", []string{"Authorization", bearer, "Host", "shop.example"}, 403, "host_not_allowed"},
		{"look-alike host", []string{"Authorization", bearer, "Host", "localhost.evil.example"}, 403, "host_not_allowed"},
		{"empty host", []string{"Authorization", bearer, "Host", ""}, 403, "host_not_allowed"},
		{"own origin", []string{"Authorization", bearer, "Origin", "http://localhost:9180"}, 200, ""},
		{"foreign origin", []string{"Authorization", bearer, "Origin", "https://evil.example"}, 403, "foreign_origin"},
		{"other port", []string{"Authorization", bearer, "Origin", "http://localhost:3000"}, 403, "foreign_origin"},
		{"null origin", []string{"Authorization", bearer, "Origin", "null"}, 403, "foreign_origin"},
		{"cross-site without origin", []string{"Authorization", bearer, "Sec-Fetch-Site", "cross-site"}, 403, "foreign_origin"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := fx.do("GET", "/v1/status", "", tt.headers...)
			want(t, w, tt.status, tt.code)
			for name := range w.Header() {
				if strings.HasPrefix(name, "Access-Control-") {
					t.Errorf("CORS header %s was sent", name)
				}
			}
		})
	}
	if strings.Contains(fx.log.String(), testToken[1:]) {
		t.Error("the log contains a token")
	}
}

func TestChangesRequireJSON(t *testing.T) {
	fx := setup(t, Config{})
	for _, e := range []string{
		"DELETE /v1/apps/shop/examples", "POST /v1/apps/shop/scan", "POST /v1/apps/shop/deployed",
		"POST /v1/apps/shop/rules/r2/approve", "PUT /v1/config",
	} {
		method, path, _ := strings.Cut(e, " ")
		for _, contentType := range []string{"", "text/plain", "application/x-www-form-urlencoded"} {
			want(t, fx.do(method, path, "", "Content-Type", contentType), 415, "unsupported_media_type")
		}
	}
	want(t, fx.do("POST", "/v1/apps/shop/scan", "", "Content-Type", "application/json; charset=utf-8"), 202, "")
	want(t, fx.do("POST", "/v1/apps/shop/scan", "", "Content-Type", "application/yaml"), 415, "unsupported_media_type")
	want(t, fx.do("PUT", "/v1/config", `"valid": 1`, "Content-Type", "application/yaml", "If-Match", etagOf([]byte(initialConfig))), 200, "")
}

func TestBodyLimit(t *testing.T) {
	fx := setup(t, Config{MaxBodyBytes: 20})
	body := `{"version":3` + strings.Repeat(" ", 20) + `}`
	want(t, fx.do("POST", "/v1/apps/shop/rules/r2/approve", body), 413, "body_too_large")
	if fx.rules[0].State != "proposed" {
		t.Error("the rule was approved")
	}
}

func TestOutdatedRuleVersion(t *testing.T) {
	for _, action := range []string{"approve", "reject", "retire"} {
		fx := setup(t, Config{})
		want(t, fx.do("POST", "/v1/apps/shop/rules/r2/"+action, `{"version":2}`), 409, "rule_changed")
		if fx.rules[0].State != "proposed" {
			t.Errorf("%s changed the rule", action)
		}
	}
}

func TestDecisionsAreLoggedAndReturned(t *testing.T) {
	fx := setup(t, Config{})
	w := fx.do("POST", "/v1/apps/shop/rules/r2/approve", `{"version":3}`)
	if r := decode[Rule](t, w); r.State != "active" || r.Version != 4 {
		t.Errorf("rule = %+v", r)
	}
	for _, part := range []string{"time=", "action=rule.approve", "app=shop", "target=r2", "result=ok"} {
		if !strings.Contains(fx.log.String(), part) {
			t.Errorf("the log lacks %s: %s", part, &fx.log)
		}
	}
}

func TestMapFormats(t *testing.T) {
	fx := setup(t, Config{})
	for accept, markdown := range map[string]bool{
		"":                                      false,
		"*/*":                                   false,
		"text/markdown":                         true,
		"application/json":                      false,
		"text/markdown;q=0.5, application/json": false,
		"text/markdown, */*;q=0.1":              true,
		"text/markdown;q=0":                     false,
	} {
		w := fx.do("GET", "/v1/apps/shop/map", "", "Accept", accept)
		if got := strings.HasPrefix(w.Header().Get("Content-Type"), "text/markdown"); got != markdown {
			t.Errorf("Accept %q: markdown = %v, want %v", accept, got, markdown)
		}
	}

	m := decode[AppMap](t, fx.do("GET", "/v1/apps/shop/map", ""))
	if len(m.Endpoints) != 2 || m.Endpoints[0].Path != "/" || m.Endpoints[0].Fields == nil {
		t.Errorf("map = %+v", m)
	}

	got := fx.do("GET", "/v1/apps/shop/map", "", "Accept", "text/markdown").Body.String()
	if got != "# Map of shop\n" {
		t.Errorf("the Markdown is %q", got)
	}
}

func TestMapChangesSince(t *testing.T) {
	fx := setup(t, Config{})
	fx.do("GET", "/v1/apps/shop/map/changes?since="+url.QueryEscape("2026-01-01T13:00:00+01:00"), "")
	if !fx.since.Equal(t0) {
		t.Errorf("since = %v, want %v", fx.since, t0)
	}
}

func TestExamplesNeverIncludeMaskedValues(t *testing.T) {
	fx := setup(t, Config{})
	w := fx.do("GET", "/v1/apps/shop/examples", "")
	if strings.Contains(w.Body.String(), "leaked-secret") {
		t.Error("a masked value was sent")
	}
	p := decode[page[Example]](t, w)
	if len(p.Items) != 2 || p.Items[0].ID != "e2" || !p.Items[0].Fields[0].Masked || p.Items[1].Fields[0].Value != "shoes" {
		t.Errorf("examples = %+v", p.Items)
	}
	if fx.examples[1].Fields[0].Value != "leaked-secret" {
		t.Error("the dependency's own data was changed")
	}
	p = decode[page[Example]](t, fx.do("GET", "/v1/apps/shop/examples?endpoint=GET+/", ""))
	if len(p.Items) != 1 || p.Items[0].ID != "e1" {
		t.Errorf("filtered examples = %+v", p.Items)
	}
}

func TestDeleteExamplesScope(t *testing.T) {
	fx := setup(t, Config{})
	// None of these may be taken for "delete all".
	for _, query := range []string{"?endpont=GET+/", "?endpoint=", "?endpoint=GET+/&endpoint=GET+/a", "?endpoint=GET+/;x", "?endpoint=%zz"} {
		want(t, fx.do("DELETE", "/v1/apps/shop/examples"+query, ""), 400, "invalid_query")
	}
	want(t, fx.do("DELETE", "/v1/apps/shop/examples", `{"endpoint":"GET /"}`), 400, "invalid_body")
	if len(fx.deleted) != 0 {
		t.Fatalf("deleted %q", fx.deleted)
	}
	fx.do("DELETE", "/v1/apps/shop/examples?endpoint=GET+/", "")
	w := fx.do("DELETE", "/v1/apps/shop/examples", "")
	if !reflect.DeepEqual(fx.deleted, []string{"GET /", ""}) || strings.TrimSpace(w.Body.String()) != `{"deleted":2}` {
		t.Errorf("deleted %q, body %s", fx.deleted, w.Body)
	}
}

func TestPaging(t *testing.T) {
	fx := setup(t, Config{})
	var ids []string
	target := "/v1/apps/shop/rules?limit=1"
	for cursor := ""; ; {
		p := decode[page[Rule]](t, fx.do("GET", target+cursor, ""))
		for _, r := range p.Items {
			ids = append(ids, r.ID)
		}
		if len(ids) == 1 { // a rule that sorts first must not shift the next page
			fx.rules = append(fx.rules, Rule{ID: "r0", Version: 1, State: "proposed"})
		}
		if p.NextCursor == "" || len(ids) > 5 {
			break
		}
		cursor = "&cursor=" + p.NextCursor
	}
	if !reflect.DeepEqual(ids, []string{"r1", "r2", "r3"}) {
		t.Errorf("ids = %v", ids)
	}

	w := fx.do("GET", "/v1/apps/shop/rules?state=retired", "")
	if strings.TrimSpace(w.Body.String()) != `{"items":[]}` {
		t.Errorf("empty list = %s", w.Body)
	}
}

func TestScan(t *testing.T) {
	fx := setup(t, Config{})
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), http.LocalAddrContextKey, fx.localAddr))
	r := httptest.NewRequestWithContext(ctx, "POST", "/v1/apps/shop/scan", nil)
	r.Host = "localhost"
	r.Header.Set("Content-Type", "application/json")
	fx.handler.ServeHTTP(httptest.NewRecorder(), r)
	cancel()
	if fx.scanCtx == nil || fx.scanCtx.Err() != nil {
		t.Error("the scan stops when the request ends")
	}
	fx.scanErr = ErrScanRunning
	want(t, fx.do("POST", "/v1/apps/shop/scan", ""), 409, "scan_running")
}

func TestDeployed(t *testing.T) {
	fx := setup(t, Config{})
	fx.do("POST", "/v1/apps/shop/deployed", "")
	fx.do("POST", "/v1/apps/shop/deployed", `{"endpoints":["GET /a","POST /b/{id}"]}`)
	if !reflect.DeepEqual(fx.deploys, []string{"updated shop", "changed GET /a,POST /b/{id}", "updated shop"}) {
		t.Errorf("deploys = %q", fx.deploys)
	}
}

func TestInternalErrorHasNoDetails(t *testing.T) {
	fx := setup(t, Config{})
	fx.err = errors.New("disk on fire")
	w := fx.do("GET", "/v1/notifications", "")
	want(t, w, 500, "internal")
	if strings.Contains(w.Body.String(), "fire") || !strings.Contains(fx.log.String(), "disk on fire") {
		t.Errorf("body %s, log %s", w.Body, &fx.log)
	}
}

func TestReplaceConfig(t *testing.T) {
	const next = `{"valid":true,"n":2}`
	fx := setup(t, Config{})
	w := fx.do("GET", "/v1/config", "")
	if w.Body.String() != initialConfig {
		t.Errorf("config = %s", w.Body)
	}
	etag := w.Header().Get("ETag")

	want(t, fx.do("PUT", "/v1/config", next), 428, "if_match_required")
	want(t, fx.do("PUT", "/v1/config", "{", "If-Match", etag), 422, "invalid_config")
	want(t, fx.do("PUT", "/v1/config", next, "If-Match", `"old"`), 412, "config_changed")
	want(t, fx.do("PUT", "/v1/config", `{"n":2}`, "If-Match", etag), 422, "invalid_config")
	want(t, fx.do("PUT", "/v1/config", `{"valid":true,"unstartable":1}`, "If-Match", etag), 500, "reload_failed")
	if b, _ := os.ReadFile(fx.config.Path); string(b) != initialConfig || fx.running != initialConfig {
		t.Fatalf("a refused configuration took effect: file %s, running %s", b, fx.running)
	}

	w = fx.do("PUT", "/v1/config", next, "If-Match", etag)
	want(t, w, 200, "")
	if b, _ := os.ReadFile(fx.config.Path); string(b) != next || fx.running != next {
		t.Errorf("file %s, running %s", b, fx.running)
	}
	if got := fx.do("GET", "/v1/config", "").Header().Get("ETag"); got == etag || got != w.Header().Get("ETag") {
		t.Errorf("ETag = %s", got)
	}
	info, err := os.Stat(fx.config.Path)
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, err = %v", info.Mode(), err)
	}
	if files, _ := os.ReadDir(filepath.Dir(fx.config.Path)); len(files) != 1 {
		t.Errorf("temporary files are left: %v", files)
	}
	want(t, fx.do("PUT", "/v1/config", next, "If-Match", etag), 412, "config_changed")
}

func TestReplaceReadOnlyConfig(t *testing.T) {
	fx := setup(t, Config{})
	if err := os.Chmod(fx.config.Path, 0o440); err != nil {
		t.Fatal(err)
	}
	w := fx.do("PUT", "/v1/config", `{"valid":true}`, "If-Match", etagOf([]byte(initialConfig)))
	want(t, w, 409, "config_read_only")
	if fx.running != initialConfig {
		t.Error("the configuration was reloaded")
	}
}

func TestReplaceConfigThroughSymlink(t *testing.T) {
	fx := setup(t, Config{})
	target := fx.config.Path
	fx.config.Path = filepath.Join(t.TempDir(), "link.json")
	if err := os.Symlink(target, fx.config.Path); err != nil {
		t.Fatal(err)
	}
	want(t, fx.do("PUT", "/v1/config", `{"valid":2}`, "If-Match", etagOf([]byte(initialConfig))), 200, "")
	if b, _ := os.ReadFile(target); string(b) != `{"valid":2}` {
		t.Errorf("the link's target = %s", b)
	}
}

func TestReloadFromDisk(t *testing.T) {
	fx := setup(t, Config{})
	write := func(content string) {
		if err := os.WriteFile(fx.config.Path, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	write("secret: hunter2")
	if err := fx.config.Reload(t.Context()); err == nil || fx.running != initialConfig {
		t.Errorf("err = %v, running %s", err, fx.running)
	}
	w := fx.do("GET", "/v1/config", "")
	want(t, w, 409, "invalid_config")
	if strings.Contains(w.Body.String(), "hunter2") || w.Header().Get("ETag") == "" {
		t.Errorf("headers %v, body %s", w.Header(), w.Body)
	}
	write(`"valid": 3`)
	if err := fx.config.Reload(t.Context()); err != nil || fx.running != `"valid": 3` {
		t.Errorf("err = %v, running %s", err, fx.running)
	}
}

func TestServe(t *testing.T) {
	deps := depsOf(t, &fake{}, &ConfigFile{})
	deps.Version, deps.Started = "v1.2.3", time.Now().Add(-time.Hour)
	api, err := New(Config{}, deps, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api)
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL + "/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%s: %s, %v", resp.Status, b, err)
	}
	for _, part := range []string{`"version":"v1.2.3"`, `"uptime_seconds":3600`, `"approval_mode":"approve"`} {
		if !bytes.Contains(b, []byte(part)) {
			t.Errorf("the status lacks %s: %s", part, b)
		}
	}
}

func TestStatusShowsTheClient(t *testing.T) {
	type status struct {
		Client struct{ Name, Access string }
	}
	if c := decode[status](t, setup(t, Config{}).do("GET", "/v1/status", "")).Client; c.Name != "local" || c.Access != "full" {
		t.Errorf("without a token: %+v", c)
	}
	for _, access := range accessLevels {
		fx := setup(t, Config{Clients: []Client{{Name: "soc", Token: testToken, Access: access}}})
		w := fx.do("GET", "/v1/status", "", "Authorization", "Bearer "+testToken)
		if c := decode[status](t, w).Client; c.Name != "soc" || c.Access != string(access) {
			t.Errorf("%s: %+v", access, c)
		}
	}
}

func TestWhoDecided(t *testing.T) {
	fx := setup(t, Config{Clients: []Client{{Name: "soc", Token: testToken, Access: AccessOperate}}})
	token := []string{"Authorization", "Bearer " + testToken}
	want(t, fx.do("POST", "/v1/apps/shop/rules/r2/approve", `{"version":3,"actor":"Åsa"}`, token...), 200, "")
	want(t, fx.do("POST", "/v1/apps/shop/rules/r1/retire", `{"version":1}`, token...), 200, "")
	want(t, fx.do("POST", "/v1/apps/shop/rules/reject", `{"rules":[{"id":"r3","version":1}],"actor":"Bo"}`, token...), 200, "")
	for id, by := range map[string]Decider{"r2": {"soc", "Åsa"}, "r1": {"soc", ""}, "r3": {"soc", "Bo"}} {
		r := decode[Rule](t, fx.do("GET", "/v1/apps/shop/rules/"+id, "", token...))
		if r.ID != id || len(r.History) != 1 || r.History[0].Decider != by {
			t.Errorf("%s: got %+v, want a decision by %+v", id, r, by)
		}
	}
	for _, line := range []string{"by=soc", "claimed_actor=Åsa", "claimed_actor=Bo"} {
		if !strings.Contains(fx.log.String(), line) {
			t.Errorf("%q is missing in the log:\n%s", line, &fx.log)
		}
	}
}

func TestRulesWithAPendingChange(t *testing.T) {
	fx := setup(t, Config{})
	fx.rules[1].Pending = &PendingChange{Loosens: true}
	for query, ids := range map[string]string{
		"pending=true": "r1", "pending=false": "r2 r3", "pending=true&state=proposed": "", "": "r1 r2 r3",
	} {
		var got []string
		for _, r := range decode[page[Rule]](t, fx.do("GET", "/v1/apps/shop/rules?"+query, "")).Items {
			got = append(got, r.ID)
		}
		if strings.Join(got, " ") != ids {
			t.Errorf("%q gave %v, want %s", query, got, ids)
		}
	}
}

func TestDecideOnSeveralRules(t *testing.T) {
	fx := setup(t, Config{})
	w := fx.do("POST", "/v1/apps/shop/rules/approve",
		`{"rules":[{"id":"r2","version":3},{"id":"r3","version":9},{"id":"r1","version":1}]}`)
	var got struct {
		Items []struct {
			ID    string
			Rule  *Rule
			Error *errorBody
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 || len(got.Items) != 3 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if i := got.Items[0]; i.ID != "r2" || i.Error != nil || i.Rule == nil || i.Rule.State != "active" {
		t.Errorf("r2: %+v", i)
	}
	if i := got.Items[1]; i.Rule != nil || i.Error == nil || i.Error.Code != "rule_changed" {
		t.Errorf("r3: %+v", i)
	}
	if i := got.Items[2]; i.Rule != nil || i.Error == nil || i.Error.Code != "invalid_state" {
		t.Errorf("r1: %+v", i)
	}
}
