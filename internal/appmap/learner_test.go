package appmap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func open(t *testing.T, cfg Config) *Learner {
	t.Helper()
	cfg.App = "shop"
	l, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// wait returns when everything sent so far has been learned.
func (l *Learner) wait() {
	for len(l.core.queue) > 0 {
		time.Sleep(time.Millisecond)
	}
	// The last one may have left the queue without being learned yet.
	time.Sleep(5 * time.Millisecond)
	l.core.mu.Lock()
	defer l.core.mu.Unlock()
}

type visit struct {
	method, target, contentType, body string
	status                            int
	header                            http.Header // of the response
	cookie                            string
}

// send lets the visitor with the given number make a request.
func send(l *Learner, visitor int, v visit) {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		for k, h := range v.header {
			w.Header()[k] = h
		}
		if v.status != 0 {
			w.WriteHeader(v.status)
		}
		io.WriteString(w, "ok")
	})
	method := v.method
	if method == "" {
		method = "GET"
	}
	r := httptest.NewRequest(method, v.target, strings.NewReader(v.body))
	r.RemoteAddr = fmt.Sprintf("81.2.%d.7:1234", visitor)
	if v.contentType != "" {
		r.Header.Set("Content-Type", v.contentType)
	}
	if v.cookie != "" {
		r.Header.Set("Cookie", v.cookie)
	}
	l.Middleware(app).ServeHTTP(httptest.NewRecorder(), r)
}

func sendAll(l *Learner, visitors, times int, v visit) {
	for i := range times {
		send(l, i%visitors, v)
	}
	l.wait()
}

func order(quantity int, color string) visit {
	return visit{method: "POST", target: "/orders?ref=start", contentType: "application/json",
		body: fmt.Sprintf(`{"quantity":%d,"color":%q,"email":"anna%d@example.com","password":"hemligt%d"}`, quantity, color, quantity, quantity)}
}

func TestLearnsAnEndpoint(t *testing.T) {
	l := open(t, Config{})
	for i := range 30 {
		send(l, i%5, order(i%5+1, []string{"red", "blue"}[i%2]))
	}
	send(l, 1, visit{method: "POST", target: "/orders", status: 422})
	l.wait()

	e := l.Snapshot().Endpoint("POST", "/orders")
	if e == nil || e.State != StateLearned || e.Seen.Count != 30 || e.Seen.Sources != 5 || e.Seen.Hashes != nil {
		t.Fatalf("got %+v", e)
	}
	if e.Behaviour.Statuses[200] != 30 || e.Behaviour.Statuses[422] != 1 || e.Behaviour.ResponseTypes["text/html"] != 30 {
		t.Errorf("got %+v", e.Behaviour)
	}
	q := e.Field(InJSON, "quantity")
	if !slices.Equal(q.ConfirmedKinds(), []Kind{KindInteger}) || q.Highest.Value != 3 || q.Lowest.Value != 3 {
		t.Errorf("limits must be what three sources reached, got %+v", q)
	}
	c := e.Field(InJSON, "color")
	if c.ValuesPartial || len(c.Values) != 2 || !c.Values[0].Seen.Confirmed {
		t.Errorf("want both colors listed, got %+v", c)
	}
	for _, name := range []string{"email", "password"} {
		if f := e.Field(InJSON, name); !f.Sensitive || len(f.Values) > 0 {
			t.Errorf("%s: got %+v", name, f)
		}
	}
	if e.Field(InQuery, "ref") == nil {
		t.Error("the query field is missing")
	}
}

func TestOneVisitorCannotShapeTheMap(t *testing.T) {
	l := open(t, Config{})
	sendAll(l, 5, 30, order(2, "red"))
	for i := range 200 {
		send(l, 99, visit{method: "POST", target: "/orders?isAdmin=1", contentType: "application/json",
			body: fmt.Sprintf(`{"quantity":%d,"color":%q}`, 1000000+i, strings.Repeat("x", 500))})
		send(l, 99, visit{target: "/made-up"})
	}
	l.wait()
	m := l.Snapshot()
	e := m.Endpoint("POST", "/orders")
	if f := e.Field(InQuery, "isAdmin"); f.Seen.Confirmed {
		t.Error("the field must not be confirmed")
	}
	if q := e.Field(InJSON, "quantity"); q.Highest.Value != 2 {
		t.Errorf("the range moved to %v", q.Highest.Value)
	}
	if c := e.Field(InJSON, "color"); c.MaxLength.Value != 4 {
		t.Errorf("the length moved to %v", c.MaxLength.Value)
	}
	if e := m.Endpoint("GET", "/made-up"); e.State != StateLearning {
		t.Errorf("got %v", e.State)
	}
	own := 0
	for _, ex := range l.Examples("POST", "/orders") {
		if slices.ContainsFunc(ex.Inputs, func(x ExampleInput) bool { return x.Name == "isAdmin" }) {
			own++
		}
	}
	if own == 0 || own > 10 {
		t.Errorf("one visitor has %d of the examples, want at most a fifth", own)
	}
}

func TestNotLearnedFrom(t *testing.T) {
	l := open(t, Config{MinSources: 1, Suspicious: func(r *http.Request) bool { return r.URL.Path == "/flagged" }})
	for _, target := range []string{"/flagged", "/?q=%3Cscript%3Ealert(1)", "/?q='+or+1=1", "/.env", "/a/%2e%2e/b",
		"/?id=1+union+all+select+1", "/?u=$%7Bjndi:ldap://x%7D"} {
		send(l, 1, visit{target: target})
	}
	send(l, 1, visit{method: "PROPFIND", target: "/"})
	send(l, 1, visit{target: "/missing", status: 404})
	send(l, 1, visit{target: "/broken", status: 500})
	l.wait()
	m := l.Snapshot()
	if len(m.Endpoints) != 0 {
		t.Errorf("learned %+v", m.Endpoints[0])
	}
	var n int64
	for _, c := range m.Skipped {
		n += c
	}
	if n != 8 {
		t.Errorf("got %v", m.Skipped)
	}
}

func TestNothingSensitiveReachesDisk(t *testing.T) {
	dir := t.TempDir()
	l := open(t, Config{Dir: dir})
	for i := range 30 {
		send(l, i%5, visit{method: "POST", target: "/users/kalle?note=fri+text+om+n%C3%A5gon", cookie: "sid=kakhemlis",
			contentType: "application/x-www-form-urlencoded", body: "pw=losen123&q=mejla+bo@example.com&color=red"})
	}
	send(l, 1, visit{target: "/secret-path-of-anna"})
	send(l, 1, visit{method: "POST", target: "/users/kalle?annas-field=annas-value"})
	l.wait()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "map.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"fri text", "kakhemlis", "losen123", "bo@example", "anna", "81.2."} {
		if bytes.Contains(data, []byte(secret)) {
			t.Errorf("%q is on disk", secret)
		}
	}
	if !bytes.Contains(data, []byte(`"red"`)) {
		t.Error("the ordinary value is missing")
	}
	if info, _ := os.Stat(filepath.Join(dir, "map.json")); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
}

func TestFieldThatTurnsOutSensitive(t *testing.T) {
	l := open(t, Config{MinSources: 1})
	send(l, 1, visit{target: "/s?q=cykel"})
	send(l, 1, visit{target: "/s?q=anna@example.com"})
	send(l, 1, visit{target: "/s?q=hjul"})
	l.wait()
	f := l.Snapshot().Endpoint("GET", "/s").Field(InQuery, "q")
	if !f.Sensitive || len(f.Values) > 0 {
		t.Errorf("got %+v", f)
	}
	for _, ex := range l.Examples("", "") {
		if x := ex.Inputs[0]; !x.Masked || x.Value != "" {
			t.Errorf("got %+v", x)
		}
	}
}

func TestSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	l := open(t, Config{Dir: dir})
	sendAll(l, 5, 30, order(2, "red"))
	if err := l.RecordFinding(Finding{Path: "/admin", Status: 200, Label: "admin page"}); err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(l.Snapshot())
	examples := l.Examples("", "")
	l.Close()

	l = open(t, Config{Dir: dir})
	after, _ := json.Marshal(l.Snapshot())
	if !bytes.Equal(before, after) {
		t.Errorf("before %s\nafter  %s", before, after)
	}
	if got := l.Examples("", ""); len(got) != len(examples) || len(got) == 0 {
		t.Errorf("%d examples, want %d", len(got), len(examples))
	}
	// The salt is kept, so that known visitors are not counted twice.
	sendAll(l, 5, 5, order(2, "red"))
	if e := l.Snapshot().Endpoint("POST", "/orders"); e.Seen.Sources != 5 || e.Seen.Count != 35 {
		t.Errorf("got %+v", e.Seen)
	}
}

func TestReloadKeepsLearning(t *testing.T) {
	dir := t.TempDir()
	first := open(t, Config{Dir: dir})
	sendAll(first, 5, 10, visit{target: "/a"})
	second := open(t, Config{Dir: dir, MinRequests: 5})
	sendAll(first, 5, 5, visit{target: "/a"}) // a request that was in progress
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	first.Close() // has no effect
	sendAll(second, 5, 5, visit{target: "/a"})
	e := second.Snapshot().Endpoint("GET", "/a")
	if e.Seen.Count != 20 || e.State != StateLearned {
		t.Errorf("got %+v", e)
	}
	second.Close()
	send(second, 1, visit{target: "/a"}) // must not block or panic
}

func TestDamagedFileIsAnError(t *testing.T) {
	for _, content := range []string{"", "{", "{}", `{"version":99}`, `{"version":1,"salt":"AA==","map":{"endpoints":[null]}}`} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "map.json"), []byte(content), 0o600)
		if l, err := Open(Config{Dir: dir}); err == nil {
			l.Close()
			t.Errorf("%q was accepted", content)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, "map.json")); string(got) != content {
			t.Errorf("%q was overwritten", content)
		}
	}
}

func TestFindingsAreNotTraffic(t *testing.T) {
	l := open(t, Config{})
	l.RecordFinding(Finding{Path: "/admin?x=1", Status: 200, Label: "admin page"})
	l.RecordFinding(Finding{Path: "/old", Status: 200})
	l.RecordFinding(Finding{Path: "/old", Status: 404})
	m := l.Snapshot()
	if len(m.Endpoints) != 1 {
		t.Fatalf("got %d endpoints", len(m.Endpoints))
	}
	e := m.Endpoints[0]
	if e.Path != "/admin" || e.State != StateScanned || e.Seen.Count != 0 {
		t.Errorf("got %+v", e)
	}
	sendAll(l, 3, 3, visit{target: "/admin"})
	if e := l.Snapshot().Endpoints[0]; e.State != StateLearning || e.Scan == nil || e.LearningSince.IsZero() {
		t.Errorf("got %+v", e)
	}
}

func TestRelearn(t *testing.T) {
	l := open(t, Config{Dir: t.TempDir()})
	for i := range 30 {
		send(l, i%5, visit{target: fmt.Sprintf("/users/%d?old=1", i+1)})
		send(l, i%5, visit{target: "/about"})
	}
	l.wait()
	got := l.Relearn("/users/7", "/nowhere")
	if !slices.Equal(got, []string{"GET /users/{id}"}) {
		t.Fatalf("got %v", got)
	}
	m := l.Snapshot()
	e := m.Endpoint("GET", "/users/{id}")
	if e.State != StateRelearning || e.Seen.Count != 0 || len(e.Fields) > 0 || len(l.Examples("GET", "/users/{id}")) > 0 {
		t.Errorf("got %+v", e)
	}
	if m.Endpoint("GET", "/about").State != StateLearned {
		t.Error("the other endpoint must not be affected")
	}
	sendAll(l, 5, 19, visit{target: "/users/7?new=1"})
	if e := l.Snapshot().Endpoint("GET", "/users/{id}"); e.State != StateRelearning {
		t.Errorf("got %v too early", e.State)
	}
	sendAll(l, 5, 1, visit{target: "/users/7?new=1"})
	e = l.Snapshot().Endpoint("GET", "/users/{id}")
	if e.State != StateLearned || e.Field(InQuery, "old") != nil || e.Field(InQuery, "new") == nil {
		t.Errorf("got %+v", e)
	}
}

func TestNamesInPathsAreFolded(t *testing.T) {
	l := open(t, Config{ExamplesPerEndpoint: 100})
	l.RecordFinding(Finding{Path: "/blog/admin", Status: 200})
	sendAll(l, 5, 5, visit{method: "POST", target: "/blog/new"})
	sendAll(l, 5, 5, visit{target: "/blog/new"})
	for i := range 40 {
		slug := fmt.Sprintf("/blog/post-%c%c", 'a'+i%26, 'a'+i/26)
		send(l, i%5, visit{target: slug + "?page=2"})
		send(l, (i+1)%5, visit{target: slug})
	}
	l.wait()
	m := l.Snapshot()
	var paths []string
	for _, e := range m.Endpoints {
		paths = append(paths, e.Method+" "+e.Path)
	}
	want := []string{"GET /blog/admin", "GET /blog/new", "POST /blog/new", "GET /blog/{name}"}
	if !slices.Equal(paths, want) {
		t.Fatalf("got %q", paths)
	}
	e := m.Endpoints[3]
	if e.Seen.Count != 80 || e.State != StateLearned || e.Behaviour.Statuses[200] != 80 {
		t.Errorf("got %+v", e)
	}
	if f := e.Field(InPath, "2"); f.Seen.Count != 80 || !slices.Equal(f.ConfirmedKinds(), []Kind{KindWord}) || f.MaxLength.Value != 8 {
		t.Errorf("got %+v", f)
	}
	if f := e.Field(InQuery, "page"); f.Seen.Count != 40 || len(f.Values) != 1 {
		t.Errorf("got %+v", f)
	}
	for _, ex := range l.Examples("GET", "/blog/{name}") {
		if ex.Inputs[0].Location != InPath || !strings.HasPrefix(ex.Inputs[0].Value, "post-") {
			t.Fatalf("got %+v", ex)
		}
	}
}

func TestFewVisitorsCannotFoldRealPages(t *testing.T) {
	l := open(t, Config{})
	sendAll(l, 5, 25, visit{target: "/account"})
	for i := range 60 {
		send(l, 90+i%2, visit{target: fmt.Sprintf("/made-up-%c%c", 'a'+i%26, 'a'+i/26)})
	}
	l.wait()
	m := l.Snapshot()
	if m.Endpoint("GET", "/{name}") != nil || m.Endpoint("GET", "/account") == nil {
		t.Error("two visitors made a real page disappear from the map")
	}
}

func TestSmallRequestsStaySmallOnTheMap(t *testing.T) {
	l := open(t, Config{MinSources: 1})
	deep := strings.Repeat(`{"`+strings.Repeat("a", 60)+`":`, 20) + `{"x":1,"y":2}` + strings.Repeat("}", 20)
	send(l, 1, visit{method: "POST", target: "/deep", contentType: "application/json", body: deep})
	send(l, 1, visit{target: strings.Repeat("/a", 5000)})
	l.wait()
	if m := l.Snapshot(); len(m.Endpoints) != 0 || m.Skipped[string(ProblemTooComplex)] != 2 {
		t.Errorf("learned %d endpoints, skipped %v", len(m.Endpoints), m.Skipped)
	}
}

func TestFullMapMakesRoom(t *testing.T) {
	l := open(t, Config{MaxEndpoints: 3})
	sendAll(l, 3, 3, visit{target: "/real/page"})
	for i := range 20 {
		send(l, 1, visit{target: fmt.Sprintf("/junk-%c", 'a'+i)})
	}
	l.wait()
	m := l.Snapshot()
	if len(m.Endpoints) != 3 || m.Endpoint("GET", "/real/page") == nil {
		t.Errorf("got %d endpoints", len(m.Endpoints))
	}
}

func TestFullListOfFieldsMakesRoom(t *testing.T) {
	l := open(t, Config{})
	for i := range 300 {
		send(l, 1, visit{target: fmt.Sprintf("/s?junk%c%c=1", 'a'+i%26, 'a'+i/26)})
	}
	sendAll(l, 3, 3, visit{target: "/s?q=1"})
	e := l.Snapshot().Endpoint("GET", "/s")
	if f := e.Field(InQuery, "q"); f == nil || !f.Seen.Confirmed || len(e.Fields) > maxFields {
		t.Errorf("q is %+v among %d fields", f, len(e.Fields))
	}
}

func TestRetention(t *testing.T) {
	l := open(t, Config{MinSources: 1})
	send(l, 1, visit{target: "/s?color=red"})
	l.wait()
	l.core.prune(time.Now().Add(29 * 24 * time.Hour))
	if len(l.Examples("", "")) != 1 {
		t.Error("deleted too early")
	}
	l.core.prune(time.Now().Add(31 * 24 * time.Hour))
	f := l.Snapshot().Endpoint("GET", "/s").Field(InQuery, "color")
	if len(l.Examples("", "")) != 0 || len(f.Values) != 0 || !f.ValuesPartial {
		t.Errorf("got %+v", f)
	}
}

func TestDeleteExamples(t *testing.T) {
	dir := t.TempDir()
	l := open(t, Config{Dir: dir, MinSources: 1})
	send(l, 1, visit{target: "/a"})
	send(l, 1, visit{target: "/b"})
	l.wait()
	if n, err := l.DeleteExamples("GET", "/a"); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if got := l.Examples("", ""); len(got) != 1 || got[0].Path != "/b" {
		t.Errorf("got %+v", got)
	}
	var f file
	data, _ := os.ReadFile(filepath.Join(dir, "map.json"))
	if json.Unmarshal(data, &f); len(f.Examples) != 1 {
		t.Errorf("%d examples on disk", len(f.Examples))
	}
}

func TestChanges(t *testing.T) {
	l := open(t, Config{})
	send(l, 1, visit{target: "/a?x=1"})
	l.wait()
	if got := l.Snapshot().Changes(time.Time{}); len(got) != 0 {
		t.Errorf("one visitor is not a change: %+v", got)
	}
	since := time.Now()
	sendAll(l, 3, 3, visit{target: "/a?x=1"})
	l.RecordFinding(Finding{Path: "/admin", Status: 200})
	l.Relearn("/a")
	got := l.Snapshot().Changes(since)
	if len(got) != 2 || got[0].Kind != ChangeFinding || got[1].Kind != ChangeRelearning {
		t.Errorf("got %+v", got)
	}
	sendAll(l, 3, 3, visit{target: "/a?x=1"})
	got = l.Snapshot().Changes(since)
	if len(got) != 4 || got[2].Kind != ChangeEndpoint || got[3].Kind != ChangeField || got[3].Field != "x" {
		t.Errorf("got %+v", got)
	}
	if got := l.Snapshot().Changes(time.Now()); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}

func TestSources(t *testing.T) {
	c := open(t, Config{}).core
	for _, p := range []struct {
		a, b string
		same bool
	}{
		{"81.2.3.4:1", "81.2.3.200:2", true},
		{"81.2.3.4:1", "81.2.4.4:1", false},
		{"192.168.1.2:1", "192.168.1.3:1", false},
		{"[2001:db8:1:2::1]:1", "[2001:db8:1:ffff::1]:1", true},
		{"[2001:db8:1::1]:1", "[2001:db8:2::1]:1", false},
		{"[::ffff:81.2.3.4]:1", "81.2.3.9:1", true},
	} {
		if got := c.source(p.a) == c.source(p.b); got != p.same {
			t.Errorf("%s and %s: same source = %v", p.a, p.b, got)
		}
	}
}

func TestRedirects(t *testing.T) {
	l := open(t, Config{})
	sendAll(l, 3, 3, visit{method: "POST", target: "/login", status: 303, header: http.Header{"Location": {"/users/12?x=1"}}})
	sendAll(l, 3, 3, visit{method: "POST", target: "/login", status: 303, header: http.Header{"Location": {"https://pay.example.net/a"}}})
	r := l.Snapshot().Endpoint("POST", "/login").Behaviour.Redirects
	if len(r) != 2 || !r["/users/{id}"].Confirmed || !r["pay.example.net"].Confirmed {
		t.Errorf("got %v", r)
	}
}

func TestMiddlewareIsTransparent(t *testing.T) {
	l := open(t, Config{})
	srv := httptest.NewServer(l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/upgrade" {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			io.WriteString(conn, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
			conn.Close()
			return
		}
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusCreated)
		body, _ := io.ReadAll(r.Body)
		w.Write(body)
		w.(http.Flusher).Flush()
	})))
	defer srv.Close()
	long := `{"a":"` + strings.Repeat("x", 3*DefaultMaxBody) + `"}`
	resp, err := http.Post(srv.URL+"/x", "application/json", io.MultiReader(strings.NewReader(long)))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 201 || string(got) != long {
		t.Errorf("status %d, %d bytes", resp.StatusCode, len(got))
	}
	if resp, err := http.Get(srv.URL + "/upgrade"); err != nil || resp.StatusCode != 204 {
		t.Errorf("%v %v", resp, err)
	}
}

func TestConcurrentUse(t *testing.T) {
	l := open(t, Config{Dir: t.TempDir()})
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 100 {
				send(l, g, order(i, "red"))
				send(l, g, visit{target: fmt.Sprintf("/p/n%c%c", 'a'+i%26, 'a'+g)})
				switch i % 20 {
				case 0:
					l.Snapshot().WriteMarkdown(io.Discard)
				case 5:
					l.Relearn("/orders")
				case 10:
					l.RecordFinding(Finding{Path: "/admin", Status: 200})
				case 15:
					l.DeleteExamples("", "")
				}
			}
		})
	}
	wg.Wait()
}

func TestMarkdown(t *testing.T) {
	l := open(t, Config{})
	for i := range 30 {
		send(l, i%5, order(i%5+1, []string{"red", "blue"}[i%2]))
		send(l, i%5, visit{target: fmt.Sprintf("/products/%d", i+1), cookie: "sid=1"})
	}
	sendAll(l, 5, 30, visit{target: "/x?a%7C%60b%0A=%7Cc%60"})
	send(l, 1, visit{target: "/private-thing"})
	l.wait()
	l.RecordFinding(Finding{Path: "/admin", Status: 200, Label: "admin page", Title: "<b>Admin</b> `x`"})
	l.Relearn("/products/1")
	var b strings.Builder
	if err := l.Snapshot().WriteMarkdown(&b); err != nil {
		t.Fatal(err)
	}
	t.Log(b.String())
	for _, want := range []string{
		"# Map of shop",
		"- `GET /admin`: admin page, titled `<b>Admin</b> 'x'`, answers 200",
		"### `POST /orders`",
		"| `color` | json | always | word, up to 4 bytes | only `blue`, `red` |",
		"| `password` | json | always | word, up to 8 bytes | masked |",
		"Another 1 endpoint seen from too few visitors",
		"## Being learned again",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(b.String(), "private-thing") {
		t.Error("shows an unconfirmed address")
	}
}

func BenchmarkMiddleware(b *testing.B) {
	l, _ := Open(Config{})
	defer l.Close()
	h := l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	body := `{"quantity":2,"color":"red","email":"anna@example.com"}`
	for b.Loop() {
		r := httptest.NewRequest("POST", "/orders?ref=start", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
}

func TestSecondUpdateBeforeAnyTrafficRestartsLearning(t *testing.T) {
	l, err := Open(Config{App: "a", MinSources: 1, MinRequests: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	h := l.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/x", nil))
	for deadline := time.Now().Add(5 * time.Second); len(l.Snapshot().Endpoints) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("nothing was learned")
		}
	}
	l.Relearn("/x")
	second := time.Now()
	l.Relearn("/x")
	if e := l.Snapshot().Endpoints[0]; e.LearningSince.Before(second) || e.State != StateRelearning {
		t.Errorf("learning since %v in state %s, want after %v", e.LearningSince, e.State, second)
	}
}

// TestAFewCannotShapeABusyEndpoint covers someone with access to more networks
// than MinSources, such as through a VPN.
func TestAFewCannotShapeABusyEndpoint(t *testing.T) {
	odd := visit{method: "POST", target: "/orders?isAdmin=1", contentType: "application/json", body: `{"quantity":"all"}`}
	for _, tt := range []struct {
		users, others int
		want          bool
	}{{4, 3, true}, {60, 5, false}, {60, 8, true}} {
		l := open(t, Config{})
		sendAll(l, tt.users, 60, order(2, "red"))
		for i := range 3 * tt.others {
			send(l, 200+i%tt.others, odd)
		}
		l.wait()
		e := l.Snapshot().Endpoint("POST", "/orders")
		if got := e.Field(InQuery, "isAdmin").Seen.Confirmed; got != tt.want {
			t.Errorf("%+v: the field is confirmed: %v", tt, got)
		}
		if got := e.Field(InJSON, "quantity").Kinds[KindWord].Confirmed; got != tt.want {
			t.Errorf("%+v: the kind is confirmed: %v", tt, got)
		}
	}
}

func TestRareUseIsLearnedInTime(t *testing.T) {
	c := &core{cfg: Config{MinSources: 3}}
	var ev Evidence
	start := time.Now()
	see := func(source uint64, after time.Duration) {
		c.see(&ev, observation{source: source, time: start.Add(after)}, 8, 8)
	}
	see(1, 0)
	see(2, time.Hour)
	see(2, 2*patience)
	if ev.Confirmed {
		t.Error("two sources were enough")
	}
	ev = Evidence{}
	see(1, 0)
	see(2, 0)
	see(3, patience-time.Hour)
	if ev.Confirmed {
		t.Error("confirmed too early")
	}
	see(1, patience)
	if !ev.Confirmed {
		t.Error("never confirmed")
	}
}
