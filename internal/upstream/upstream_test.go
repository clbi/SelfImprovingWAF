package upstream

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func named(t *testing.T, name string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s", name, body)
	}))
	t.Cleanup(s.Close)
	return s
}

// deadURL is an address where nothing listens.
func deadURL(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return "http://" + l.Addr().String()
}

func newPool(t *testing.T, cfg Config) *Pool {
	t.Helper()
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func proxy(t *testing.T, p *Pool) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(&httputil.ReverseProxy{
		Rewrite:   func(r *httputil.ProxyRequest) { r.SetXForwarded() },
		Transport: p,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, ErrNoUpstream) {
				w.WriteHeader(503)
				return
			}
			w.WriteHeader(502)
		},
	})
	t.Cleanup(s.Close)
	return s
}

func fetch(t *testing.T, method, url, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func TestWeightedRoundRobin(t *testing.T) {
	a, b := named(t, "a"), named(t, "b")
	s := proxy(t, newPool(t, Config{Upstreams: []Upstream{{URL: a.URL, Weight: 2}, {URL: b.URL}}}))
	got := ""
	for range 6 {
		_, body := fetch(t, "GET", s.URL, "")
		got += body[:1]
	}
	if got != "abaaba" {
		t.Errorf("order = %s, want abaaba", got)
	}
}

func TestLeastConnPrefersIdle(t *testing.T) {
	a, b := &upstream{weight: 1}, &upstream{weight: 1}
	a.inFlight.Store(3)
	b.inFlight.Store(1)
	if leastConn([]*upstream{a, b}) != b {
		t.Error("the busiest upstream was chosen")
	}
	b.inFlight.Store(3)
	a.weight = 5
	if leastConn([]*upstream{a, b}) != a {
		t.Error("weight was ignored")
	}
}

func TestIPHashIsStableAndSpreads(t *testing.T) {
	cfg := Config{Upstreams: []Upstream{{URL: "http://a"}, {URL: "http://b"}, {URL: "http://c"}}}
	all, _ := cfg.build()
	count := map[*upstream]int{}
	for i := range 3000 {
		key := fmt.Sprintf("10.0.%d.%d", i/256, i%256)
		full := byHash(all, key)
		count[full]++
		if fewer := byHash(all[:2], key); full != all[2] && fewer != full {
			t.Fatal("a client moved although its upstream remained")
		}
	}
	for _, b := range all {
		if count[b] < 800 || count[b] > 1200 {
			t.Errorf("%s got %d of 3000 clients", b.url, count[b])
		}
	}
}

func TestDeadUpstreamIsSkippedAndBodyKept(t *testing.T) {
	a := named(t, "a")
	dead := deadURL(t)
	p := newPool(t, Config{Upstreams: []Upstream{{URL: dead}, {URL: a.URL}}})
	s := proxy(t, p)
	for range 4 {
		if code, body := fetch(t, "POST", s.URL, "hello"); code != 200 || body != "a hello" {
			t.Fatalf("got %d %q", code, body)
		}
	}
	if st := p.Status(); !st[0].Avoided || st[1].Avoided {
		t.Errorf("status = %+v", st)
	}
	eventually(t, "nothing in flight", func() bool {
		st := p.Status()
		return st[0].InFlight == 0 && st[1].InFlight == 0
	})
}

func TestAvoidedUpstreamIsUsedWhenAlone(t *testing.T) {
	a := named(t, "a")
	p := newPool(t, Config{Upstreams: []Upstream{{URL: a.URL}}})
	p.upstreams[0].avoidedUntil.Store(time.Now().Add(time.Hour).UnixNano())
	if code, _ := fetch(t, "GET", proxy(t, p).URL, ""); code != 200 {
		t.Errorf("status = %d", code)
	}
}

func TestOnlySafeRequestsAreRepeated(t *testing.T) {
	var hits atomic.Int64
	hangup := func() *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			hits.Add(1)
			panic(http.ErrAbortHandler)
		}))
		t.Cleanup(s.Close)
		return s
	}
	p := newPool(t, Config{Upstreams: []Upstream{{URL: hangup().URL}, {URL: hangup().URL}}})
	for _, c := range []struct {
		method, body string
		want         int64
	}{{"GET", "", 2}, {"POST", "", 1}, {"POST", "x", 1}, {"GET", "x", 1}} {
		hits.Store(0)
		req := httptest.NewRequest(c.method, "/", strings.NewReader(c.body))
		if c.body == "" {
			req.Body = http.NoBody
		}
		if _, err := p.RoundTrip(req); err == nil {
			t.Fatal("expected an error")
		}
		if hits.Load() != c.want {
			t.Errorf("%s with body %q: %d attempts, want %d", c.method, c.body, hits.Load(), c.want)
		}
	}
	for _, st := range p.Status() {
		if st.Avoided {
			t.Error("a dropped connection made the upstream avoided")
		}
	}
}

func TestHealthChecks(t *testing.T) {
	var up atomic.Bool
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/base/health" || !up.Load() {
			w.WriteHeader(500)
		}
	}))
	defer flaky.Close()
	p := newPool(t, Config{
		Upstreams:   []Upstream{{URL: flaky.URL + "/base/"}},
		HealthCheck: &HealthCheck{Path: "/health", Interval: 10 * time.Millisecond},
	})
	s := proxy(t, p)
	eventually(t, "unhealthy", func() bool { return !p.Status()[0].Healthy })
	if st := p.Status()[0]; st.LastError != "unexpected status 500" {
		t.Errorf("last error = %q", st.LastError)
	}
	if code, _ := fetch(t, "GET", s.URL, ""); code != 503 {
		t.Errorf("status = %d, want 503", code)
	}
	up.Store(true)
	eventually(t, "healthy", func() bool { return p.Status()[0].Healthy })
}

func TestHealthThresholds(t *testing.T) {
	check := HealthCheck{HealthyAfter: 2, UnhealthyAfter: 2}
	b := &upstream{healthy: true}
	fail := errors.New("down")
	for i, step := range []struct {
		err  error
		want bool
	}{{nil, true}, {fail, true}, {nil, true}, {fail, true}, {fail, false}, {nil, false}, {nil, true}} {
		if b.record(step.err, check); b.healthy != step.want {
			t.Fatalf("step %d: healthy = %v", i, b.healthy)
		}
	}
	first := &upstream{healthy: true}
	if first.record(fail, check); first.healthy {
		t.Error("the first probe should decide on its own")
	}
}

func TestUpstreamPathPrefix(t *testing.T) {
	var got string
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.RequestURI }))
	defer a.Close()
	s := proxy(t, newPool(t, Config{Upstreams: []Upstream{{URL: a.URL + "/app/"}}}))
	fetch(t, "GET", s.URL+"/x%2Fy/z?q=1", "")
	if got != "/app/x%2Fy/z?q=1" {
		t.Errorf("upstream saw %q", got)
	}
}

func TestUpgradedConnection(t *testing.T) {
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		line, _ := rw.ReadString('\n')
		io.WriteString(conn, "echo "+line)
	}))
	defer a.Close()
	p := newPool(t, Config{Upstreams: []Upstream{{URL: a.URL}}})
	conn, err := net.Dial("tcp", proxy(t, p).Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != 101 {
		t.Fatalf("%v %v", res, err)
	}
	if n := p.Status()[0].InFlight; n != 1 {
		t.Errorf("in flight = %d, want 1", n)
	}
	io.WriteString(conn, "hi\n")
	if line, _ := br.ReadString('\n'); line != "echo hi\n" {
		t.Errorf("got %q", line)
	}
	conn.Close()
	eventually(t, "nothing in flight", func() bool { return p.Status()[0].InFlight == 0 })
}

func TestInvalidConfig(t *testing.T) {
	ok := []Upstream{{URL: "http://a"}}
	for name, cfg := range map[string]Config{
		"no upstreams": {},
		"scheme":       {Upstreams: []Upstream{{URL: "ftp://a"}}},
		"no scheme":    {Upstreams: []Upstream{{URL: "app:8080"}}},
		"password":     {Upstreams: []Upstream{{URL: "http://u:p@a"}}},
		"duplicate":    {Upstreams: []Upstream{{URL: "http://a"}, {URL: "http://a"}}},
		"weight":       {Upstreams: []Upstream{{URL: "http://a", Weight: -1}}},
		"policy":       {Upstreams: ok, Policy: "best"},
		"check path":   {Upstreams: ok, HealthCheck: &HealthCheck{Path: "health"}},
	} {
		if cfg.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := (Config{Upstreams: ok}).Validate(); err != nil {
		t.Error(err)
	}
}
