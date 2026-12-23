package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/upstream"
)

func named(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, name) })
}

func TestRouterPicksAppByDomain(t *testing.T) {
	rt := NewRouter(map[string]http.Handler{
		"example.com":     named("root"),
		"*.example.com":   named("wild"),
		"api.example.com": named("api"),
		"::1":             named("v6"),
	})
	for host, want := range map[string]string{
		"example.com":      "root",
		"EXAMPLE.com.:80":  "root",
		"api.example.com":  "api",
		"shop.example.com": "wild",
		"[::1]:8080":       "v6",
		"[::1]":            "v6",
	} {
		w := httptest.NewRecorder()
		rt.ServeHTTP(w, &http.Request{Host: host})
		if w.Body.String() != want {
			t.Errorf("%s went to %q, want %q", host, w.Body, want)
		}
	}
	for _, host := range []string{"", "other.test", "a.b.example.com", "badexample.com"} {
		w := httptest.NewRecorder()
		rt.ServeHTTP(w, &http.Request{Host: host})
		if w.Code != http.StatusMisdirectedRequest {
			t.Errorf("%q got status %d, want 421", host, w.Code)
		}
	}
}

func pool(t *testing.T, cfg upstream.Config) *upstream.Pool {
	t.Helper()
	p, err := upstream.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

// front starts an upstream app behind the proxy and the access log.
func front(t *testing.T, app http.HandlerFunc) (*httptest.Server, *bytes.Buffer) {
	t.Helper()
	backend := httptest.NewServer(app)
	t.Cleanup(backend.Close)
	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	srv := httptest.NewServer(AccessLog(log, strings.ToUpper, New(pool(t, upstream.Config{Upstreams: []upstream.Upstream{{URL: backend.URL}}}), log)))
	t.Cleanup(srv.Close)
	return srv, &logs
}

func TestUpstreamKeepsHostAndReplacesForwardedHeaders(t *testing.T) {
	srv, _ := front(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s|%s|%s|%s", r.Host, r.Header.Get("X-Forwarded-For"), r.Header.Get("X-Forwarded-Host"), r.RequestURI)
	})
	req, _ := http.NewRequest("GET", srv.URL+"/a%2Fb?q=1", nil)
	req.Host = "shop.test"
	req.Header.Set("X-Forwarded-For", "6.6.6.6")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if want := "shop.test|127.0.0.1|shop.test|/a%2Fb?q=1"; string(body) != want {
		t.Errorf("the app saw %q, want %q", body, want)
	}
}

func TestUpstreamFailures(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	ask := func(transport http.RoundTripper) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		New(transport, slog.New(slog.DiscardHandler)).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if strings.Contains(w.Body.String(), addr) {
			t.Error("the answer reveals the upstream address")
		}
		return w
	}

	cfg := upstream.Config{Upstreams: []upstream.Upstream{{URL: "http://" + addr}}}
	if w := ask(pool(t, cfg)); w.Code != http.StatusBadGateway {
		t.Errorf("status = %d for an upstream that is down, want 502", w.Code)
	}

	cfg.HealthCheck = &upstream.HealthCheck{Interval: time.Millisecond, UnhealthyAfter: 1}
	checked := pool(t, cfg)
	for deadline := time.Now().Add(5 * time.Second); checked.Status()[0].Healthy; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the health check never failed")
		}
	}
	if w := ask(checked); w.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d with no healthy upstream, want 503", w.Code)
	}
}

func TestStreamingReachesClientBeforeTheResponseEnds(t *testing.T) {
	release := make(chan struct{})
	srv, _ := front(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		<-release
	})
	defer close(release)
	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || line != "first\n" {
		t.Errorf("read %q, %v", line, err)
	}
}

func TestProtocolUpgradePassesThrough(t *testing.T) {
	srv, _ := front(t, func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		rw.Flush()
		line, _ := rw.ReadString('\n')
		rw.WriteString("echo " + line)
		rw.Flush()
	})
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade failed: %v, %v", resp, err)
	}
	fmt.Fprint(conn, "hi\n")
	if line, _ := br.ReadString('\n'); line != "echo hi\n" {
		t.Errorf("read %q", line)
	}
}

func TestAccessLogLeavesOutQueryValues(t *testing.T) {
	srv, logs := front(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		io.WriteString(w, "tea")
	})
	resp, err := srv.Client().Get(srv.URL + "/login?password=hunter2")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	srv.Close() // Waits for the request, so that the log line is written.

	if strings.Contains(logs.String(), "hunter2") {
		t.Errorf("the log holds a query value: %s", logs)
	}
	var line struct {
		Path, Client  string
		Status, Bytes int
		Aborted       bool
	}
	if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
		t.Fatal(err)
	}
	if line.Path != "/LOGIN" || line.Client != "127.0.0.1" || line.Status != 418 || line.Bytes != 3 || line.Aborted {
		t.Errorf("unexpected log line: %s", logs)
	}
}
