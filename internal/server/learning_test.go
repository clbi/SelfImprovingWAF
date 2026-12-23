package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/adminapi"
	"github.com/clbi/SelfImprovingWAF/internal/appmap"
	"github.com/clbi/SelfImprovingWAF/internal/events"
	"github.com/clbi/SelfImprovingWAF/internal/rules"
	"github.com/clbi/SelfImprovingWAF/internal/scanner"
)

// visitor sends requests from an address of its own, so that it counts as an
// independent source.
func visitor(n int) *http.Client {
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 1, byte(n))}}
	return &http.Client{Transport: &http.Transport{DialContext: dialer.DialContext}}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("gave up waiting: %s", what)
		}
	}
}

// TestFromTrafficToRules follows the whole way: traffic becomes a map, the map
// becomes rules, a person approves them, and a deploy pauses them.
func TestFromTrafficToRules(t *testing.T) {
	backend := app(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/admin", "/products/1", "/products/2", "/products/3", "/orders", "/static/app.js":
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, "<html><body>hello</body></html>")
		default:
			http.NotFound(w, r)
		}
	})
	plain, admin := freeAddr(t), freeAddr(t)
	path := filepath.Join(t.TempDir(), "waf.yaml")
	settings := fmt.Sprintf(`
listen: {http: '%s'}
admin: {listen: '%s'}
data_dir: '%s'
rule_interval: 50ms
apps:
  - name: shop
    domains: [a.test]
    upstreams: ['%s']
    scan: {request_interval: 1ms, confirm_delay: 1ms}
    learning: {min_sources: 3, min_requests: 3}
    rules: {access_networks: [10.0.0.0/8]}
`, plain, admin, t.TempDir(), backend)
	if err := os.WriteFile(path, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	s := New(path, "test", io.Discard)
	if err := s.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.Shutdown(ctx)
	})

	send := func(client *http.Client, method, path, body string) int {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+plain+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "a.test"
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.Header.Set("Accept", "*/*")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	call := func(method, path, body string, into any) int {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+admin+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		if into != nil {
			if err := json.Unmarshal(data, into); err != nil {
				t.Fatalf("%s %s gave %d %s", method, path, resp.StatusCode, data)
			}
		}
		return resp.StatusCode
	}
	listRules := func() []adminapi.Rule {
		var list struct{ Items []adminapi.Rule }
		call("GET", "/v1/apps/shop/rules?limit=1000", "", &list)
		return list.Items
	}
	find := func(kind, endpoint string) *adminapi.Rule {
		for _, r := range listRules() {
			if r.Kind == kind && r.Endpoint == endpoint {
				return &r
			}
		}
		return nil
	}

	if code := send(http.DefaultClient, "GET", "/products/1?q=%27%20OR%201%3D1--%20-", ""); code != http.StatusForbidden {
		t.Errorf("an SQL injection gave %d", code)
	}

	for n := 1; n <= 4; n++ {
		client := visitor(n)
		for i := range 3 {
			send(client, "GET", "/", "")
			send(client, "GET", "/static/app.js", "")
			send(client, "GET", fmt.Sprintf("/products/%d", i+1), "")
			if code := send(client, "POST", "/orders", fmt.Sprintf(`{"product": %d, "quantity": %d}`, i+1, i+1)); code != 200 {
				t.Fatalf("a normal order gave %d", code)
			}
		}
	}
	eventually(t, "rules are proposed", func() bool {
		return find("unknown_field", "POST /orders") != nil && find("method", "/products/{id}") != nil && find("access", "/admin") != nil
	})

	// Nothing is enforced before a person has approved it.
	if code := send(visitor(9), "POST", "/orders", `{"product": 1, "quantity": 1, "isAdmin": true}`); code != 200 {
		t.Errorf("a proposal blocked a request with %d", code)
	}
	approve := func(kind, endpoint string) {
		t.Helper()
		r := find(kind, endpoint)
		if r == nil {
			t.Fatalf("no %s rule for %s", kind, endpoint)
		}
		if code := call("POST", "/v1/apps/shop/rules/"+r.ID+"/approve", fmt.Sprintf(`{"version": %d, "actor": "Bo"}`, r.Version), nil); code != 200 {
			t.Fatalf("approving the %s rule for %s gave %d", kind, endpoint, code)
		}
	}
	for _, r := range [][2]string{{"unknown_field", "POST /orders"}, {"method", "/products/{id}"}, {"unknown_path", ""}, {"access", "/admin"}} {
		approve(r[0], r[1])
	}
	for _, tt := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/orders", `{"product": 1, "quantity": 1}`, 200},
		{"POST", "/orders", `{"product": 1, "quantity": 1, "isAdmin": true}`, 403},
		{"GET", "/products/2", "", 200},
		{"POST", "/products/2", `{}`, 403},
		{"GET", "/static/app.js", "", 200},
		{"GET", "/", "", 200},
		{"GET", "/nowhere", "", 403},
		{"GET", "/admin", "", 403},
		{"GET", "/Admin/", "", 403},
		{"GET", "/x/..%2fadmin", "", 403},
		{"GET", "/x/..;/admin", "", 403},
		{"GET", "/%2561dmin", "", 403},
		{"GET", "/admin.json", "", 403},
		{"GET", "/admin%20", "", 403},
		// A body that is too large to read must not hide a field.
		{"POST", "/orders", `{"product": 1, "quantity": 1, "isAdmin": true, "quantity": ` + strings.Repeat(" ", 70_000) + `1}`, 403},
		{"POST", "/orders", `{"product": 1, "quantity": 1, "isAdmin"`, 400}, // by the core rules
		{"POST", "/Orders/", `{"product": 1, "quantity": 1, "isAdmin": true}`, 403},
	} {
		if code := send(visitor(1), tt.method, tt.path, tt.body); code != tt.want {
			t.Errorf("%s %s %s gave %d, want %d", tt.method, tt.path, tt.body, code, tt.want)
		}
	}

	// The scan runs on its own beside the traffic, so its end is waited for.
	var happened struct{ Items []events.Event }
	eventually(t, "the scan has finished", func() bool {
		happened.Items = nil
		call("GET", "/v1/events?limit=1000", "", &happened)
		return slices.ContainsFunc(happened.Items, func(e events.Event) bool { return e.Type == events.ScanFinished })
	})
	reacted := map[string]bool{}
	for _, e := range happened.Items {
		switch e.Type {
		case events.RequestBlocked:
			reacted[e.Source+" "+e.URI] = e.RuleID != "" && e.ClientIP == "127.0.1.1" && e.VHost == "a.test"
		case events.RuleChanged:
			byPerson := e.Client == adminapi.LocalName && e.Actor == "Bo"
			reacted[e.Action+" by "+e.By] = e.RuleID != "" && e.App == "shop" && byPerson == (e.By == rules.ByPerson)
		default:
			reacted[string(e.Type)] = true
		}
	}
	for _, want := range []string{"learned_rule /orders", "access_rule /admin", "proposed by waf", "approved by person",
		"scan_started", "scan_finished", "waf_started"} {
		if !reacted[want] {
			t.Errorf("no event %q in %+v", want, happened.Items)
		}
	}

	// A deploy pauses the learned rules it names, but never access rules.
	if code := call("POST", "/v1/apps/shop/deployed", `{"endpoints": ["POST /orders"]}`, nil); code != http.StatusAccepted {
		t.Errorf("the deploy signal gave %d", code)
	}
	if r := find("unknown_field", "POST /orders"); r.State != "paused" {
		t.Errorf("the rule is %s after a deploy, want paused", r.State)
	}
	if r := find("access", "/admin"); r.State != "active" {
		t.Errorf("the access rule is %s after a deploy, want active", r.State)
	}
	if code := send(visitor(1), "POST", "/orders", `{"product": 1, "quantity": 1, "isAdmin": true}`); code != 200 {
		t.Errorf("a paused rule blocked with %d", code)
	}

	// Rules survive a reload.
	if err := s.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	if code := send(visitor(1), "GET", "/nowhere", ""); code != 403 {
		t.Errorf("an unknown path gave %d after a reload", code)
	}

	var m adminapi.AppMap
	call("GET", "/v1/apps/shop/map", "", &m)
	if !slices.ContainsFunc(m.Endpoints, func(e adminapi.Endpoint) bool { return e.Method == "GET" && e.Path == "/products/{id}" }) {
		t.Errorf("map = %+v", m)
	}
	for _, r := range listRules() {
		if onField := r.Kind == "type" || r.Kind == "limits"; onField != (r.Field != nil) {
			t.Errorf("a %s rule has the field %v", r.Kind, r.Field)
		}
	}
	for _, path := range []string{"map/changes", "examples", "findings"} {
		var list struct{ Items []json.RawMessage }
		if code := call("GET", "/v1/apps/shop/"+path, "", &list); code != 200 || len(list.Items) == 0 {
			t.Errorf("%s gave %d with %d items", path, code, len(list.Items))
		}
	}
	var notes struct{ Items []adminapi.Notification }
	if call("GET", "/v1/notifications", "", &notes); len(notes.Items) == 0 {
		t.Error("nobody was told that rules were paused")
	}
}

func TestAnAppThatIsNotScanned(t *testing.T) {
	backend := app(t, func(http.ResponseWriter, *http.Request) {})
	plain, admin := freeAddr(t), freeAddr(t)
	path := filepath.Join(t.TempDir(), "waf.yaml")
	settings := fmt.Sprintf(`
listen: {http: '%s'}
admin: {listen: '%s'}
data_dir: '%s'
apps:
  - name: shop
    domains: [a.test]
    upstreams: ['%s']
    scan: {enabled: false}
`, plain, admin, t.TempDir(), backend)
	if err := os.WriteFile(path, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	s := New(path, "test", io.Discard)
	if err := s.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Shutdown(context.Background()) })
	for _, tt := range []struct {
		action, body string
		want         int
	}{
		{"scan", "", http.StatusConflict},
		{"deployed", "", http.StatusConflict},
		{"deployed", `{"endpoints": ["GET /"]}`, http.StatusAccepted},
	} {
		resp, err := http.Post("http://"+admin+"/v1/apps/shop/"+tt.action, "application/json", strings.NewReader(tt.body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tt.want {
			t.Errorf("%s %s gave %d, want %d", tt.action, tt.body, resp.StatusCode, tt.want)
		}
	}
}

func learnedEndpoint(method, path string, fields ...*appmap.Field) *appmap.Endpoint {
	return &appmap.Endpoint{Method: method, Path: path, State: appmap.StateLearned,
		Seen: appmap.Evidence{Count: 50, Sources: 5, Confirmed: true}, Fields: fields}
}

func field(loc appmap.Location, name string, confirmed bool, high float64, kinds ...appmap.Kind) *appmap.Field {
	f := &appmap.Field{Location: loc, Name: name, Seen: appmap.Evidence{Sources: 5, Confirmed: confirmed}, Kinds: map[appmap.Kind]*appmap.Evidence{},
		Lowest: appmap.Limit{Value: 1, Confirmed: true}, Highest: appmap.Limit{Value: high, Confirmed: true}, MaxLength: appmap.Limit{Value: 8, Confirmed: true, Steady: 9}}
	for _, k := range kinds {
		f.Kinds[k] = &appmap.Evidence{Confirmed: true}
	}
	return f
}

func TestRuleSnapshot(t *testing.T) {
	learning := learnedEndpoint("DELETE", "/carts/{id}")
	learning.State = appmap.StateLearning
	snap := ruleSnapshot(&appmap.Map{Endpoints: []*appmap.Endpoint{
		learnedEndpoint("GET", "/users/{id}/orders/{id}",
			field(appmap.InPath, "2", true, 9, appmap.KindInteger), field(appmap.InPath, "4", true, 9, appmap.KindInteger)),
		learnedEndpoint("GET", "/x/{id}", field(appmap.InPath, "2", true, 9, appmap.KindInteger), field(appmap.InQuery, "n", true, 5, appmap.KindInteger)),
		learnedEndpoint("GET", "/x/{uuid}", field(appmap.InPath, "2", true, 0, appmap.KindUUID), field(appmap.InQuery, "n", true, 7, appmap.KindInteger)),
		learnedEndpoint("POST", "/y",
			field(appmap.InForm, "a", true, 5, appmap.KindInteger), field(appmap.InJSON, "a", true, 5, appmap.KindWord),
			field(appmap.InJSON, "empty", true, 0, appmap.KindEmpty), field(appmap.InJSON, "injected", false, 0, appmap.KindBool)),
		learnedEndpoint("GET", "/carts/{id}"),
		learning,
	}})
	byPath := map[string]rules.MapEndpoint{}
	for _, e := range snap.Endpoints {
		byPath[e.Path] = e
	}
	if len(byPath) != 3 || len(snap.Endpoints) != 3 {
		t.Fatalf("endpoints = %v, want /carts to wait until DELETE is learned", byPath)
	}
	two := byPath["/users/{id}/orders/{id2}"]
	if len(two.Fields) != 2 || two.Fields[0].Name != "id" || two.Fields[1].Name != "id2" {
		t.Errorf("fields = %+v", two.Fields)
	}
	merged := byPath["/x/{value}"]
	if len(merged.Fields) != 2 || !slices.Equal(merged.Fields[0].Types, []string{"integer", "uuid"}) || merged.Fields[0].Max != nil || *merged.Fields[1].Max != 7 {
		t.Errorf("merged fields = %+v", merged.Fields)
	}
	body := byPath["/y"]
	if len(body.Fields) != 2 || !slices.Contains(body.Fields[0].Types, rules.TypeString) || body.Fields[0].Max != nil || body.Fields[1].Types != nil {
		t.Errorf("body fields = %+v", body.Fields)
	}
}

func TestRequestsForRules(t *testing.T) {
	parse := func(target string) (rules.Request, error) {
		return ruleSource{}.Parse("a", httptest.NewRequest("GET", target, nil))
	}
	req, err := parse("/x/12/?price=1,5&name=bo")
	if err != nil || len(req.Path) != 2 || req.Path[1].Type != rules.TypeInteger {
		t.Errorf("request = %+v, %v", req, err)
	}
	if f := req.Fields; len(f) != 2 || f[0].Type != rules.TypeNumber || f[0].Text != "1.5" || f[1].Type != rules.TypeString {
		t.Errorf("fields = %+v", f)
	}
	if req, err := parse("/"); err != nil || len(req.Path) != 1 || req.Path[0].Text != "" {
		t.Errorf("the root gave %+v, %v", req, err)
	}
	for _, path := range []string{"/a/%2e%2e/admin", "/a%2fadmin", `/a%5cadmin`, "/a%00"} {
		if req, err := parse(path); err != nil || !req.Ambiguous {
			t.Errorf("%s gave %+v, %v", path, req, err)
		}
	}
	if req, err := parse("//admin;x=1"); err != nil || req.Ambiguous || len(req.Loose) != 1 {
		t.Errorf("an odd path gave %+v, %v", req, err)
	}
}

func TestExamplesForRules(t *testing.T) {
	ex := ruleExample(appmap.Example{Method: "GET", Path: "/x/{id}/{token}/{file}.js", Inputs: []appmap.ExampleInput{
		{Location: appmap.InPath, Name: "2", Kind: appmap.KindInteger, Value: "7"},
		{Location: appmap.InPath, Name: "3", Kind: appmap.KindToken, Masked: true},
		{Location: appmap.InQuery, Name: "mail", Kind: appmap.KindEmail, Masked: true},
		{Location: appmap.InQuery, Name: appmap.UnconfirmedField, Masked: true},
	}})
	req := ex.Request
	if len(req.Path) != 4 || req.Path[1].Text != "7" || !req.Path[2].Masked || req.Path[3].Masked {
		t.Errorf("path = %+v", req.Path)
	}
	if len(req.Fields) != 1 || !req.Fields[0].Masked || !req.Incomplete {
		t.Errorf("request = %+v", req)
	}
}

func TestRelearnPathsFollowWhatPauses(t *testing.T) {
	m := &appmap.Map{Endpoints: []*appmap.Endpoint{{Method: "GET", Path: "/x/{uuid}"}}}
	got := relearnPaths(m, []rules.AppChange{
		{Endpoint: rules.Endpoint{Path: "/page"}, Parts: []string{rules.PartAssets, rules.PartSoftware}},
		{Endpoint: rules.Endpoint{Path: "/form"}, Parts: []string{rules.PartForms}, Forms: []rules.Endpoint{{Method: "POST", Path: "/send"}}},
		{Endpoint: rules.Endpoint{Path: "/api"}, Parts: []string{"body"}},
		{Endpoint: rules.Endpoint{Path: "/x/{value}"}},
	})
	if want := []string{"/api", "/send", "/x/{uuid}", "/x/{value}"}; !slices.Equal(got, want) {
		t.Errorf("relearnPaths() = %v, want %v", got, want)
	}
}

func TestFormsAreRememberedAcrossRestarts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "scanner")
	s, err := openForms(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"/old", "/new", "/new"} {
		err := s.record(scanner.Finding{App: "a", Path: "/contact", Forms: []scanner.Form{{Method: "POST", Action: action}, {Method: "POST"}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	if s, err = openForms(dir); err != nil {
		t.Fatal(err)
	}
	if got := s.targets("a", "/contact"); len(got) != 2 || got[0].Path != "/new" || got[1].Path != "/old" {
		t.Errorf("targets = %+v", got)
	}
}
