package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type recorder struct {
	mu       sync.Mutex
	findings map[string]Finding // by method and path
	updates  []Update
	fail     bool
}

func (r *recorder) RecordFinding(_ context.Context, f Finding) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.findings == nil {
		r.findings = map[string]Finding{}
	}
	r.findings[f.Method+" "+f.Path] = f
	return nil
}

func (r *recorder) RecordUpdate(_ context.Context, u Update) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return errors.New("sink is down")
	}
	r.updates = append(r.updates, u)
	return nil
}

func (r *recorder) take() []Update {
	r.mu.Lock()
	defer r.mu.Unlock()
	u := r.updates
	r.updates = nil
	return u
}

func (r *recorder) found(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.findings[key]
	return ok
}

type memStore struct {
	mu sync.Mutex
	m  map[string]*Snapshot
}

func (s *memStore) Load(app string) (*Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[app], nil
}

func (s *memStore) Save(app string, snap *Snapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]*Snapshot{}
	}
	s.m[app] = snap.clone()
	return nil
}

// app is a small application whose pages can be replaced while it runs.
type app struct {
	mu       sync.Mutex
	pages    map[string]string
	fallback http.HandlerFunc
	down     bool
	requests []*http.Request
	times    []time.Time
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.requests = append(a.requests, r)
	a.times = append(a.times, time.Now())
	if a.down {
		http.Error(w, "down", http.StatusBadGateway)
		return
	}
	body, ok := a.pages[r.URL.Path]
	switch {
	case !ok && a.fallback != nil:
		a.fallback(w, r)
	case !ok:
		http.NotFound(w, r)
	case strings.HasPrefix(body, "redirect:"):
		http.Redirect(w, r, strings.TrimPrefix(body, "redirect:"), http.StatusFound)
	default:
		switch {
		case strings.HasSuffix(r.URL.Path, ".js"):
			w.Header().Set("Content-Type", "text/javascript")
		case strings.HasSuffix(r.URL.Path, ".json"):
			w.Header().Set("Content-Type", "application/json")
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		io.WriteString(w, strings.ReplaceAll(body, "COUNTER", fmt.Sprint("n", len(a.requests))))
	}
}

func (a *app) set(p, body string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pages[p] = body
}

func (a *app) setDown(down bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.down = down
}

func (a *app) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.requests)
}

func (a *app) requested(p string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.ContainsFunc(a.requests, func(r *http.Request) bool { return r.URL.Path == p })
}

// inProcess delivers requests without a network, so that time can be faked.
type inProcess struct{ h http.Handler }

func (t *inProcess) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	t.h.ServeHTTP(w, r)
	return w.Result(), nil
}

var quiet = slog.New(slog.DiscardHandler)

// scanOnce scans a over a real local connection.
func scanOnce(t *testing.T, a *app, cfg Config) (*recorder, *Snapshot) {
	t.Helper()
	srv := httptest.NewServer(a)
	defer srv.Close()
	cfg.RequestInterval, cfg.ConfirmDelay = time.Nanosecond, time.Nanosecond
	c, err := newClient(Target{App: "shop", URL: srv.URL, Host: "shop.example", Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	rec := &recorder{}
	s, err := newSession(t.Context(), c, rec, quiet)
	if err != nil {
		t.Fatal(err)
	}
	snap, changes, err := s.scan(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) > 0 {
		t.Errorf("first scan reported changes: %v", changes)
	}
	return rec, snap
}

func TestFetchSendsTheTargetsHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-From-Waf") != "s" || r.UserAgent() != userAgent {
			t.Errorf("headers = %v", r.Header)
		}
	}))
	defer srv.Close()
	c, err := newClient(Target{App: "shop", URL: srv.URL, Header: http.Header{"X-From-Waf": {"s"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if _, err := c.fetch(t.Context(), "/"); err != nil {
		t.Fatal(err)
	}
}

func TestScanFindsAddresses(t *testing.T) {
	a := &app{pages: map[string]string{
		"/": `<a href="/products?page=2&sort=x">P</a> <a href="https://shop.example/about-us">A</a>
			<a href="https://other.example/elsewhere">O</a> <a href="//other.example/elsewhere2">O</a>
			<a href="/logout">L</a> <a href="/item/7/deleteItem">D</a> <a href="mailto:a@b.c">M</a>
			<script src="/app.js"></script>`,
		"/products":    `<form method="post" action="/cart"><input name="qty" type="number" required value="secret-value"><select name="size"></select></form>`,
		"/about-us":    `hi`,
		"/app.js":      `1`,
		"/admin":       "redirect:/admin/login?next=/admin",
		"/admin/login": `<form method="post"><input name="user"><input name="password" type="password"></form>`,
		"/robots.txt":  "User-agent: *\nDisallow: /hidden # x\nDisallow: /*.pdf\nSitemap: https://shop.example/map.xml",
		"/hidden":      `hidden`,
		"/map.xml":     `<urlset><url><loc>https://shop.example/from-map</loc></url><url><loc>https://other.example/no</loc></url></urlset>`,
		"/from-map":    `map`,
		"/openapi.json": `{"openapi":"3.0.0","servers":[{"url":"/v1"}],"paths":{
			"/orders":{"get":{"parameters":[{"name":"limit","in":"query"}]},"post":{}},"/orders/{id}":{"delete":{}}}}`,
		"/v1/orders": `[]`,
	}}
	rec, snap := scanOnce(t, a, Config{})

	for key, want := range map[string]Finding{
		"GET /":                  {Source: SourceRoot, Kind: KindPage, Visited: true, Status: 200},
		"GET /products":          {Source: SourceLink, Kind: KindPage, Visited: true, Status: 200},
		"GET /about-us":          {Source: SourceLink, Kind: KindPage, Visited: true, Status: 200},
		"GET /app.js":            {Source: SourceLink, Kind: KindAsset, Visited: true, Status: 200},
		"GET /admin":             {Source: SourceWordlist, Kind: KindAdmin, Visited: true, Status: 302},
		"GET /admin/login":       {Source: SourceWordlist, Kind: KindAdmin, Visited: true, Status: 200},
		"GET /hidden":            {Source: SourceRobots, Kind: KindPage, Visited: true, Status: 200},
		"GET /from-map":          {Source: SourceSitemap, Kind: KindPage, Visited: true, Status: 200},
		"GET /v1/orders":         {Source: SourceOpenAPI, Kind: KindAPI, Visited: true, Status: 200},
		"POST /v1/orders":        {Source: SourceOpenAPI, Kind: KindAPI},
		"DELETE /v1/orders/{id}": {Source: SourceOpenAPI, Kind: KindAPI},
		"GET /logout":            {Source: SourceLink, Kind: KindPage},
		"GET /item/7/deleteItem": {Source: SourceLink, Kind: KindPage},
	} {
		got, ok := rec.findings[key]
		if !ok {
			t.Errorf("%s was not found", key)
			continue
		}
		if got.Origin != OriginScan || got.App != "shop" || got.Source != want.Source || got.Kind != want.Kind ||
			got.Visited != want.Visited || got.Status != want.Status {
			t.Errorf("%s = %+v, want %+v", key, got, want)
		}
	}
	for key := range rec.findings {
		if strings.Contains(key, "elsewhere") || strings.Contains(key, "/no") || strings.Contains(key, ".env") {
			t.Errorf("unexpected finding %s", key)
		}
	}
	products := rec.findings["GET /products"]
	if !slices.Equal(products.QueryParams, []string{"page", "sort"}) {
		t.Errorf("query params = %v", products.QueryParams)
	}
	wantFields := []Field{{"qty", "number", true}, {"size", "select", false}}
	if len(products.Forms) != 1 || products.Forms[0].Action != "/cart" || products.Forms[0].Method != "POST" ||
		!slices.Equal(products.Forms[0].Fields, wantFields) {
		t.Errorf("forms = %+v", products.Forms)
	}
	if got := rec.findings["GET /admin/login"].Forms; len(got) != 1 || got[0].Action != "/admin/login" {
		t.Errorf("form without action = %+v", got)
	}
	if all := fmt.Sprint(rec.findings, snap); strings.Contains(all, "secret-value") {
		t.Error("a field value was recorded")
	}
	for _, r := range a.requests {
		if r.Method != "GET" && r.Method != "HEAD" {
			t.Errorf("sent %s %s", r.Method, r.URL)
		}
		if r.Host != "shop.example" || r.URL.RawQuery != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("sent %s with host %s", r.URL, r.Host)
		}
		if looksLikeAction(r.URL.Path) {
			t.Errorf("visited %s", r.URL)
		}
	}
}

func TestScanStaysWithinLimits(t *testing.T) {
	var links strings.Builder
	a := &app{pages: map[string]string{"/admin": "x", "/private/x": "x"}}
	for i := range 100 {
		fmt.Fprintf(&links, `<a href="/item/%d">x</a><a href="/blog/post-%c%c">x</a>`, i, 'a'+i/10, 'a'+i%10)
		a.pages[fmt.Sprintf("/item/%d", i)] = "x"
	}
	a.pages["/"] = links.String() + `<a href="/private/x">x</a><a href="/private/%78">x</a>`
	scanOnce(t, a, Config{ExcludePaths: []string{"/admin", "/private/"}})
	items, posts := 0, 0
	for _, r := range a.requests {
		switch {
		case strings.HasPrefix(r.URL.Path, "/item/"):
			items++
		case strings.HasPrefix(r.URL.Path, "/blog/"):
			posts++
		case r.URL.Path == "/admin", strings.HasPrefix(r.URL.Path, "/admin/"), strings.HasPrefix(r.URL.Path, "/private"):
			t.Errorf("visited excluded %s", r.URL)
		}
	}
	if items != maxPerTemplate || posts != maxPerDirectory {
		t.Errorf("visited %d items and %d posts", items, posts)
	}

	a.requests = nil
	scanOnce(t, a, Config{MaxRequests: 20})
	if n := len(a.requests); n != 20+3 { // three to learn how missing addresses look
		t.Errorf("sent %d requests", n)
	}
}

func TestMissingAddressesThatDoNotAnswer404(t *testing.T) {
	const shell = `<nav><a href="/admin">Admin</a></nav><div id="root"></div>`
	for name, fallback := range map[string]http.HandlerFunc{
		"single-page app": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, shell)
		},
		"error page with 200": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, "No page %s, request %d", r.URL.Path, time.Now().UnixNano())
		},
		"redirect to login": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/signin?next="+r.URL.Path, http.StatusFound)
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := &app{fallback: fallback, pages: map[string]string{
				"/": shell, "/dashboard": "a real page", "/signin": "sign in",
			}}
			rec, _ := scanOnce(t, a, Config{})
			for key := range rec.findings {
				if key != "GET /" && key != "GET /dashboard" && key != "GET /signin" {
					t.Errorf("unexpected finding %s", key)
				}
			}
			if _, ok := rec.findings["GET /dashboard"]; !ok {
				t.Error("the real page was not found")
			}
		})
	}
}

func TestExposedFilesAndListings(t *testing.T) {
	files := t.TempDir()
	if err := os.WriteFile(filepath.Join(files, "x.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	serve := func(status int, mediaType, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", mediaType)
			w.WriteHeader(status)
			io.WriteString(w, body)
		}
	}
	const binary, page = "application/octet-stream", "text/html; charset=utf-8"
	answers := map[string]struct {
		handler http.Handler
		want    Kind
	}{
		"/ftp/passwords.kdbx":  {serve(200, binary, "secret"), KindExposed},
		"/ftp/coupons.MD.BAK":  {serve(200, binary, "x"), KindExposed},
		"/ftp/server.key":      {serve(200, "text/plain", "x"), KindExposed},
		"/ftp/notes~":          {serve(200, "text/plain", "x"), KindExposed},
		"/ftp/refused.bak":     {serve(403, "text/plain", "x"), KindPage},
		"/ftp/readme.md":       {serve(200, "text/markdown", "x"), KindPage},
		"/help/server.key":     {serve(200, page, "What is a key?"), KindPage},
		"/.env":                {serve(200, "text/plain", "A=b"), KindExposed},
		"/.htpasswd":           {serve(403, "text/plain", "x"), KindPage},
		"/ftp":                 {serve(200, page, "<title>listing directory /ftp</title>"), KindListing},
		"/apache/":             {serve(200, page, "<title>Index of /apache</title>"), KindListing},
		"/tomcat/":             {serve(200, page, "<title>Directory Listing For [/tomcat/]</title>"), KindListing},
		"/iis/":                {serve(200, page, "<pre><A HREF=\"/\">[To Parent Directory]</A></pre>"), KindListing},
		"/go/":                 {http.StripPrefix("/go/", http.FileServer(http.Dir(files))), KindListing},
		"/words":               {serve(200, page, "<title>Index of words</title>"), KindPage},
		"/.well-known/things/": {serve(200, page, "<title>Index of /.well-known/things</title>"), KindPage},
	}
	mux := http.NewServeMux()
	var links strings.Builder
	for p, a := range answers {
		mux.Handle(p, a.handler)
		fmt.Fprintf(&links, "<a href=%q>x</a>", p)
	}
	mux.HandleFunc("/{$}", serve(200, page, links.String()))
	a := &app{pages: map[string]string{}, fallback: mux.ServeHTTP}
	rec, _ := scanOnce(t, a, Config{})
	got := map[string]Finding{}
	for _, f := range rec.findings {
		got[f.Path] = f
	}
	for p, a := range answers {
		if f := got[p]; !f.Visited || f.Kind != a.want {
			t.Errorf("%s = %+v, want kind %s", p, f, a.want)
		}
	}
	if m := got["/ftp/passwords.kdbx"].Method; m != http.MethodHead {
		t.Errorf("a password database was read with %s", m)
	}
}

func TestRequestsAreRateLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &app{pages: map[string]string{"/": "x"}}
		m := NewManager(&recorder{}, &memStore{}, quiet)
		defer m.Close()
		if err := m.SetTargets([]Target{{App: "shop", URL: "http://app", Transport: &inProcess{a}}}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Minute)
		m.Close()
		if len(a.times) < 50 {
			t.Fatalf("only %d requests", len(a.times))
		}
		for i := 1; i < len(a.times); i++ {
			if d := a.times[i].Sub(a.times[i-1]); d < 500*time.Millisecond {
				t.Fatalf("requests %d and %d are only %v apart", i-1, i, d)
			}
		}
	})
}

// running starts a manager for a and lets the first scan finish.
func running(t *testing.T, a *app, store Store) (*Manager, *recorder) {
	t.Helper()
	rec := &recorder{}
	m := NewManager(rec, store, quiet)
	if err := m.SetTargets([]Target{{App: "shop", URL: "http://app", Transport: &inProcess{a}}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Hour)
	if u := rec.take(); len(u) > 0 {
		t.Fatalf("updates without a change: %+v", u)
	}
	return m, rec
}

func shop() *app {
	return &app{pages: map[string]string{
		"/":           `<script src="/app.js"></script><a href="/contact-us">C</a>`,
		"/app.js":     `version 1`,
		"/contact-us": `<form method="post"><input name="email"></form>`,
	}}
}

func TestUpdateIsDetected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := shop()
		m, rec := running(t, a, &memStore{})
		defer m.Close()

		a.set("/contact-us", `<form method="post"><input name="email"><input name="phone"></form>`)
		a.set("/admin", "new")
		time.Sleep(6 * time.Minute)
		u := rec.take()
		if len(u) != 1 || u[0].Trigger != TriggerCheck || len(u[0].Changes) != 1 {
			t.Fatalf("updates = %+v", u)
		}
		if c := u[0].Changes[0]; c.Path != "/contact-us" || c.Kind != ChangeModified || !slices.Equal(c.Parts, []Part{PartForms}) {
			t.Errorf("change = %+v", c)
		}
		// The update leads to a full scan, long before the next regular one.
		time.Sleep(10 * time.Minute)
		if !rec.found("GET /admin") {
			t.Error("the new admin page was not found")
		}
		time.Sleep(48 * time.Hour)
		if u := rec.take(); len(u) > 0 {
			t.Errorf("the same update was reported again: %+v", u)
		}

		a.mu.Lock()
		delete(a.pages, "/contact-us")
		a.mu.Unlock()
		time.Sleep(6 * time.Minute)
		if u := rec.take(); len(u) != 1 || len(u[0].Changes) != 1 || u[0].Changes[0].Kind != ChangeRemoved {
			t.Errorf("updates after removal = %+v", u)
		}
	})
}

func TestNoFalseUpdates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := shop()
		a.pages["/"] = `<script src="/app.js?t=COUNTER"></script><a href="/contact-us">C</a><p>COUNTER</p>`
		m, rec := running(t, a, &memStore{})
		defer m.Close()

		a.set("/contact-us", `<h1>New text</h1><form method="post"><input name="email" value="COUNTER"></form>`)
		time.Sleep(time.Hour)
		a.setDown(true)
		time.Sleep(time.Hour)
		a.setDown(false)
		time.Sleep(48 * time.Hour)
		if u := rec.take(); len(u) > 0 {
			t.Errorf("updates = %+v", u)
		}
	})
}

func TestUpdateIsReportedAgainIfSinkFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := shop()
		m, rec := running(t, a, &memStore{})
		defer m.Close()
		rec.mu.Lock()
		rec.fail = true
		rec.mu.Unlock()
		a.set("/app.js", "version 2")
		time.Sleep(20 * time.Minute)
		rec.mu.Lock()
		rec.fail = false
		rec.mu.Unlock()
		time.Sleep(6 * time.Minute)
		if u := rec.take(); len(u) != 1 || u[0].Changes[0].Path != "/app.js" {
			t.Errorf("updates = %+v", u)
		}
	})
}

func TestDeploySignal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := shop()
		m, rec := running(t, a, &memStore{})
		defer m.Close()
		if err := m.AppUpdated("other"); err == nil {
			t.Error("an unknown app was accepted")
		}
		a.set("/admin", "new")
		a.setDown(true) // still starting
		if err := m.AppUpdated("shop"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		if u := rec.take(); len(u) != 1 || u[0].Trigger != TriggerDeploy || len(u[0].Changes) != 0 {
			t.Errorf("updates = %+v", u)
		}
		a.setDown(false)
		time.Sleep(15 * time.Minute)
		if !rec.found("GET /admin") {
			t.Error("a deploy did not lead to a full scan")
		}
	})
}

func TestUpdateDuringRestartIsDetected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := shop()
		store := FileStore{Dir: t.TempDir()}
		m, _ := running(t, a, store)
		m.Close()
		if err := m.SetTargets(nil); err == nil {
			t.Error("a closed manager accepted targets")
		}
		a.set("/app.js", "version 2")
		rec := &recorder{}
		m = NewManager(rec, store, quiet)
		defer m.Close()
		if err := m.SetTargets([]Target{{App: "shop", URL: "http://app", Transport: &inProcess{a}}}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		if u := rec.take(); len(u) != 1 || u[0].Changes[0].Path != "/app.js" {
			t.Errorf("updates = %+v", u)
		}
	})
}

func TestDeploySignalSurvivesReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, store := shop(), &memStore{}
		m, _ := running(t, a, store)
		a.set("/admin", "new")
		if err := m.AppUpdated("shop"); err != nil {
			t.Fatal(err)
		}
		m.Close()
		m, rec := running(t, a, store)
		defer m.Close()
		if !rec.found("GET /admin") {
			t.Error("the deploy was forgotten")
		}
	})
}

func TestStartScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, store := shop(), &memStore{}
		m, rec := running(t, a, store)
		if err := m.StartScan(t.Context(), "other"); err == nil {
			t.Error("an unknown app was accepted")
		}
		a.set("/admin", "new")
		ctx, cancel := context.WithCancel(t.Context())
		if err := m.StartScan(ctx, "shop"); err != nil {
			t.Fatal(err)
		}
		cancel() // the request that asked for the scan has been answered
		time.Sleep(10 * time.Second)
		if err := m.StartScan(t.Context(), "shop"); !errors.Is(err, ErrScanRunning) {
			t.Errorf("a second scan gave %v", err)
		}
		time.Sleep(3 * time.Minute) // sooner than the next check
		if !rec.found("GET /admin") {
			t.Error("the requested scan did not run")
		}
		if u := rec.take(); len(u) > 0 {
			t.Errorf("a requested scan was reported as an update: %+v", u)
		}

		// A scan that cannot run now runs when the application is back.
		a.setDown(true)
		a.set("/dashboard", "new")
		if err := m.StartScan(t.Context(), "shop"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		a.setDown(false)
		time.Sleep(10 * time.Minute)
		if !rec.found("GET /dashboard") {
			t.Error("the requested scan was given up")
		}

		// A request just before a reload is not forgotten.
		a.set("/panel", "new")
		if err := m.StartScan(t.Context(), "shop"); err != nil {
			t.Fatal(err)
		}
		m.Close()
		reload := a.count()
		m, rec = running(t, a, store)
		defer m.Close()
		if !rec.found("GET /panel") {
			t.Error("the requested scan was forgotten")
		}

		a.mu.Lock()
		defer a.mu.Unlock()
		for i, r := range a.requests {
			if r.Method != "GET" && r.Method != "HEAD" {
				t.Errorf("sent %s", r.Method)
			}
			// The new Manager after the reload starts its own pace.
			if i > 0 && i != reload && a.times[i].Sub(a.times[i-1]) < 500*time.Millisecond {
				t.Errorf("requests %d and %d came too close", i-1, i)
			}
		}
	})
}

func TestSetTargets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := shop(), shop()
		m, _ := running(t, a, &memStore{})
		defer m.Close()
		first := Target{App: "shop", URL: "http://app", Transport: m.workers["shop"].target.Transport}
		second := Target{App: "blog", URL: "http://blog", Transport: &inProcess{b}}
		before := m.workers["shop"]
		if err := m.SetTargets([]Target{first, second}); err != nil {
			t.Fatal(err)
		}
		if m.workers["shop"] != before {
			t.Error("an unchanged target was restarted")
		}
		for _, bad := range [][]Target{{first, first}, {{App: "x", URL: "ftp://x"}}, {{URL: "http://x"}}} {
			if err := m.SetTargets(bad); err == nil {
				t.Errorf("%+v was accepted", bad)
			}
		}
		time.Sleep(time.Hour)
		if !b.requested("/contact-us") {
			t.Error("the added target was not scanned")
		}
		if err := m.SetTargets([]Target{second}); err != nil {
			t.Fatal(err)
		}
		n := a.count()
		time.Sleep(48 * time.Hour)
		if a.count() != n {
			t.Error("a removed target is still being scanned")
		}
	})
}

func TestWordlistHasNoActions(t *testing.T) {
	for p := range wordlistKinds {
		if looksLikeAction(p) {
			t.Errorf("%s looks like an action", p)
		}
	}
}

func TestFileStoreKeepsNamesInside(t *testing.T) {
	s := FileStore{Dir: t.TempDir()}
	for _, app := range []string{"..", "../../x", "a/b", "shop"} {
		if err := s.Save(app, &Snapshot{Pages: map[string]Page{app: {}}}); err != nil {
			t.Fatal(err)
		}
		got, err := s.Load(app)
		if err != nil || len(got.Pages) != 1 {
			t.Errorf("Load(%q) = %v, %v", app, got, err)
		}
	}
	if got, err := s.Load("unknown"); got != nil || err != nil {
		t.Errorf("Load of an unknown app = %v, %v", got, err)
	}
}
