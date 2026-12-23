package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/config"
)

func configFor(t *testing.T, addr, upstream string) *config.Config {
	t.Helper()
	return parse(t, addr, "upstreams: ['"+upstream+"'], scan: {enabled: false}")
}

// parse returns a configuration with one app that has the given settings.
func parse(t *testing.T, addr, settings string) *config.Config {
	t.Helper()
	cfg, err := config.Parse(fmt.Appendf(nil,
		"listen: {http: '%s'}\ndata_dir: '%s'\napps:\n  - {name: a, domains: [a.test], %s}\n", addr, dataDir, settings))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// dataDir is shared, because it cannot change while a server runs.
var dataDir string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "waf-server-test")
	if err != nil {
		panic(err)
	}
	dataDir = dir
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func app(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

func says(s string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, s) }
}

// freeAddr returns an address that was free a moment ago.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func start(t *testing.T, cfg *config.Config) *Server {
	t.Helper()
	s := New(io.Discard)
	if err := s.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.Shutdown(ctx)
	})
	return s
}

func get(client *http.Client, addr string) (string, error) {
	req, err := http.NewRequest("GET", "http://"+addr+"/", nil)
	if err != nil {
		return "", err
	}
	req.Host = "a.test"
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	return string(body), err
}

func TestReloadUnderLoadLosesNoRequests(t *testing.T) {
	one, two := app(t, says("one")), app(t, says("two"))
	addr := freeAddr(t)
	s := start(t, configFor(t, addr, one))

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			client := &http.Client{Transport: &http.Transport{}}
			defer client.CloseIdleConnections()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if body, err := get(client, addr); err != nil || body != "one" && body != "two" {
					t.Errorf("got %q, %v during reloads", body, err)
					return
				}
			}
		})
	}
	for i := range 50 {
		if err := s.Apply(configFor(t, addr, []string{one, two}[i%2])); err != nil {
			t.Error(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
}

func TestRequestInProgressSurvivesReloadToAnotherAddress(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	slow := app(t, func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		io.WriteString(w, "slow")
	})
	oldAddr, newAddr := freeAddr(t), freeAddr(t)
	s := start(t, configFor(t, oldAddr, slow))

	result := make(chan string, 1)
	go func() {
		body, err := get(&http.Client{Transport: &http.Transport{}}, oldAddr)
		result <- fmt.Sprint(body, err)
	}()
	<-started
	if err := s.Apply(configFor(t, newAddr, app(t, says("new")))); err != nil {
		t.Fatal(err)
	}
	if body, err := get(http.DefaultClient, newAddr); err != nil || body != "new" {
		t.Errorf("the new address gave %q, %v", body, err)
	}
	close(release)
	if got := <-result; got != "slow<nil>" {
		t.Errorf("the request in progress got %q", got)
	}
}

func TestFailedApplyKeepsServing(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	addr := freeAddr(t)
	s := start(t, configFor(t, addr, app(t, says("one"))))
	if err := s.Apply(configFor(t, busy.Addr().String(), app(t, says("two")))); err == nil {
		t.Fatal("Apply succeeded on an address in use")
	}
	if body, err := get(http.DefaultClient, addr); err != nil || body != "one" {
		t.Errorf("got %q, %v after a failed Apply", body, err)
	}
}

func TestAppFeaturesWorkTogether(t *testing.T) {
	page := strings.Repeat("hello ", 1000)
	backend := app(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Server", "secret/1.0")
		io.WriteString(w, r.Header.Get("X-Added")+page)
	})
	addr := freeAddr(t)
	start(t, parse(t, addr, "upstreams: ['"+backend+"'], scan: {enabled: false}, compress: true, "+
		"redirects: [{from: /old, to: /new}], "+
		"headers: {request: {set: {X-Added: yes-}}, response: {remove: [Server]}}"))

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(path string) *http.Response {
		req, _ := http.NewRequest("GET", "http://"+addr+path, nil)
		req.Host = "a.test"
		req.Header.Set("Accept-Encoding", "gzip")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}

	resp := do("/")
	if resp.Header.Get("Content-Encoding") != "gzip" || resp.Header.Get("Server") != "" {
		t.Fatalf("headers = %v", resp.Header)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if body, err := io.ReadAll(zr); err != nil || string(body) != "yes-"+page {
		t.Errorf("read %d bytes, %v", len(body), err)
	}
	if resp := do("/old"); resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/new" {
		t.Errorf("redirect gave %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestStaticAppIsServedAndReplaced(t *testing.T) {
	addr := freeAddr(t)
	site := func(content string) *config.Config {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return parse(t, addr, "static: {root: '"+dir+"'}")
	}
	s := start(t, site("one"))
	if body, err := get(http.DefaultClient, addr); err != nil || body != "one" {
		t.Errorf("got %q, %v", body, err)
	}
	if err := s.Apply(site("two")); err != nil {
		t.Fatal(err)
	}
	if body, err := get(http.DefaultClient, addr); err != nil || body != "two" {
		t.Errorf("got %q, %v after a reload", body, err)
	}
}

func TestRuntimeClosesAfterItsLastRequest(t *testing.T) {
	closed := false
	rt := &runtime{onDrained: []func() error{func() error { closed = true; return nil }}, log: slog.New(slog.DiscardHandler)}
	if !rt.acquire() {
		t.Fatal("a new runtime cannot be used")
	}
	rt.retire()
	if closed {
		t.Error("closed while a request was in progress")
	}
	if rt.acquire() {
		t.Error("a retired runtime accepted a request")
	}
	rt.release()
	if !closed {
		t.Error("not closed after the last request")
	}
}

func TestAppIsScannedWithItsPublicHost(t *testing.T) {
	hosts := make(chan string, 1)
	backend := app(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case hosts <- r.Host:
		default:
		}
	})
	start(t, parse(t, freeAddr(t), "upstreams: ['"+backend+"'], scan: {request_interval: 1ms}"))
	select {
	case host := <-hosts:
		if host != "a.test" {
			t.Errorf("scanned with host %q", host)
		}
	case <-time.After(10 * time.Second):
		t.Error("the app was never scanned")
	}
}

func TestLiveLoggerFollowsReloads(t *testing.T) {
	var out bytes.Buffer
	s := New(&out)
	log := s.liveLogger().With("part", "scanner")
	use := func(level string) {
		s.current.Store(&runtime{log: newLogger(config.Log{Level: level, Format: "json"}, &out)})
	}
	use("error")
	log.Info("hidden")
	use("info")
	log.Info("shown")
	if got := out.String(); strings.Contains(got, "hidden") || !strings.Contains(got, "shown") || !strings.Contains(got, `"part":"scanner"`) {
		t.Errorf("log = %s", got)
	}
}
