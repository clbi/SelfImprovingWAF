package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/autotls"
	"github.com/clbi/SelfImprovingWAF/internal/config"
)

func configFor(t *testing.T, addr, upstream string) *config.Config {
	t.Helper()
	return parse(t, addr, "upstreams: ['"+upstream+"'], scan: {enabled: false}, protection: {mode: off}")
}

// parse returns a configuration with one app that has the given settings.
func parse(t *testing.T, addr, settings string) *config.Config {
	t.Helper()
	cfg, err := config.Parse(fmt.Appendf(nil,
		"listen: {http: '%s'}\nadmin: {enabled: false}\ndata_dir: '%s'\napps:\n  - {name: a, domains: [a.test], %s}\n", addr, dataDir, settings))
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
	s := New("unused", "test", io.Discard)
	if err := s.apply(cfg); err != nil {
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
		if err := s.apply(configFor(t, addr, []string{one, two}[i%2])); err != nil {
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
	if err := s.apply(configFor(t, newAddr, app(t, says("new")))); err != nil {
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
	if err := s.apply(configFor(t, busy.Addr().String(), app(t, says("two")))); err == nil {
		t.Fatal("apply succeeded on an address in use")
	}
	if body, err := get(http.DefaultClient, addr); err != nil || body != "one" {
		t.Errorf("got %q, %v after a failed apply", body, err)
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
	start(t, parse(t, addr, "upstreams: ['"+backend+"'], scan: {enabled: false}, protection: {mode: off}, compress: true, "+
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
	if err := s.apply(site("two")); err != nil {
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
	start(t, parse(t, freeAddr(t), "upstreams: ['"+backend+"'], scan: {request_interval: 1ms}, protection: {mode: off}"))
	select {
	case host := <-hosts:
		if host != "a.test" {
			t.Errorf("scanned with host %q", host)
		}
	case <-time.After(10 * time.Second):
		t.Error("the app was never scanned")
	}
}

func TestUpstreamWithAPrivateAuthority(t *testing.T) {
	scanned := make(chan bool, 1)
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "SelfImprovingWAF-Scanner") {
			select {
			case scanned <- true:
			default:
			}
		}
		io.WriteString(w, "secure")
	}))
	backend.Config.ErrorLog = log.New(io.Discard, "", 0) // refused handshakes
	backend.StartTLS()
	defer backend.Close()
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: backend.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	addr := freeAddr(t)
	settings := func(tls string) *config.Config {
		return parse(t, addr, "upstreams: ['"+backend.URL+"'], scan: {request_interval: 1ms}, protection: {mode: off}, upstream_tls: {"+tls+"}")
	}
	s := start(t, settings("ca_file: '"+ca+"', server_name: example.com"))
	if body, err := get(http.DefaultClient, addr); err != nil || body != "secure" {
		t.Errorf("got %q, %v", body, err)
	}
	select {
	case <-scanned:
	case <-time.After(10 * time.Second):
		t.Error("the app was never scanned")
	}
	for name, tls := range map[string]string{
		"another name":             "ca_file: '" + ca + "', server_name: other.test",
		"no private authority":     "server_name: example.com",
		"the name in the upstream": "",
	} {
		if err := s.apply(settings(tls)); err != nil {
			t.Fatal(err)
		}
		if body, err := get(http.DefaultClient, addr); err == nil {
			t.Errorf("%s: the upstream was trusted and said %q", name, body)
		}
	}
}

func TestConnectFrom(t *testing.T) {
	addr := freeAddr(t)
	settings := "upstreams: ['" + app(t, says("ok")) + "'], scan: {enabled: false}, protection: {mode: off}, connect_from: "
	s := start(t, parse(t, addr, settings+"[127.0.0.0/8]"))
	if body, err := get(http.DefaultClient, addr); err != nil || body != "ok" {
		t.Errorf("got %q, %v from an allowed network", body, err)
	}
	if err := s.apply(parse(t, addr, settings+"[10.0.0.0/8]")); err != nil {
		t.Fatal(err)
	}
	if _, err := get(http.DefaultClient, addr); err == nil || err.Error() != "status 403" {
		t.Errorf("got %v from another network", err)
	}
}

func TestLiveLoggerFollowsReloads(t *testing.T) {
	var out bytes.Buffer
	s := New("unused", "test", &out)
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

func TestHTTPSIsServedAndHTTPRedirects(t *testing.T) {
	const domain, authority = "a.example.com", "https://127.0.0.1:1/directory"
	backend := app(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Header.Get("X-Forwarded-Proto"))
	})
	dir := t.TempDir()
	roots := storeCertificate(t, dir, domain, authority)
	plain, secure := freeAddr(t), freeAddr(t)
	settings := func(app string) *config.Config {
		cfg, err := config.Parse(fmt.Appendf(nil, "listen: {http: '%s', https: '%s'}\nadmin: {enabled: false}\ndata_dir: '%s'\ntls: {directory_url: '%s'}\n"+
			"apps:\n  - {name: a, domains: [%s, a.test], upstreams: ['%s'], scan: {enabled: false}, protection: {mode: off}, %s}\n",
			plain, secure, dir, authority, domain, backend, app))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	s := start(t, settings("compress: false"))

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{ServerName: domain, RootCAs: roots}, DisableKeepAlives: true},
	}
	ask := func(url, host string) (int, string, error) {
		req, _ := http.NewRequest("GET", url, nil)
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body) + resp.Header.Get("Location"), err
	}

	for round := range 2 { // before and after a reload
		if code, body, err := ask("https://"+secure, domain); err != nil || code != 200 || body != "https" {
			t.Errorf("round %d: HTTPS gave %d %q %v", round, code, body, err)
		}
		if code, body, err := ask("http://"+plain+"/x?y=1", domain); err != nil || code != 308 || !strings.Contains(body, "https://"+domain+"/x?y=1") {
			t.Errorf("round %d: HTTP gave %d %q %v", round, code, body, err)
		}
		if code, body, err := ask("http://"+plain, "a.test"); err != nil || code != 200 || body != "http" {
			t.Errorf("round %d: a domain without HTTPS gave %d %q %v", round, code, body, err)
		}
		if err := s.apply(settings("compress: true")); err != nil {
			t.Fatal(err)
		}
	}

	if err := s.apply(settings("https: false")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ask("https://"+secure, domain); err == nil {
		t.Error("HTTPS still answers after it was turned off")
	}
	if code, body, err := ask("http://"+plain, domain); err != nil || code != 200 || body != "http" {
		t.Errorf("HTTP gave %d %q %v after HTTPS was turned off", code, body, err)
	}
}

// storeCertificate puts a self-signed certificate where autotls looks for it.
func storeCertificate(t *testing.T, dataDir, domain, authority string) *x509.CertPool {
	t.Helper()
	m, err := autotls.New(autotls.Config{Domains: []string{domain}, StorageDir: filepath.Join(dataDir, "tls"), DirectoryURL: authority})
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	dirs, _ := filepath.Glob(filepath.Join(dataDir, "tls", "*", "certs"))
	if len(dirs) != 1 {
		t.Fatalf("certificate directories = %v", dirs)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{domain}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(80 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	data := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	if err := os.WriteFile(filepath.Join(dirs[0], domain+".pem"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

func TestAdminAPIReadsAndReplacesTheConfiguration(t *testing.T) {
	plain, admin := freeAddr(t), freeAddr(t)
	settings := func(backend string) string {
		return fmt.Sprintf("listen: {http: '%s'}\nadmin: {listen: '%s'}\ndata_dir: '%s'\n"+
			"apps:\n  - {name: a, domains: [a.test], upstreams: ['%s'], scan: {enabled: false}, protection: {mode: off}}\n", plain, admin, dataDir, backend)
	}
	one, two := settings(app(t, says("one"))), settings(app(t, says("two")))
	path := filepath.Join(t.TempDir(), "waf.yaml")
	if err := os.WriteFile(path, []byte(one), 0o600); err != nil {
		t.Fatal(err)
	}
	s := New(path, "v-test", io.Discard)
	if err := s.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Shutdown(context.Background()) })

	ask := func(method, path, etag, body string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+admin+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/yaml")
		if etag != "" {
			req.Header.Set("If-Match", etag)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		content, _ := io.ReadAll(resp.Body)
		return resp, string(content)
	}
	if resp, body := ask("GET", "/v1/status", "", ""); resp.StatusCode != 200 || !strings.Contains(body, "v-test") || !strings.Contains(body, "a.test") {
		t.Errorf("status gave %d %s", resp.StatusCode, body)
	}
	resp, body := ask("GET", "/v1/config", "", "")
	if resp.StatusCode != 200 || body != one {
		t.Fatalf("config gave %d %s", resp.StatusCode, body)
	}
	etag := resp.Header.Get("ETag")
	if resp, _ := ask("PUT", "/v1/config", etag, "apps: []"); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("an invalid configuration gave %d", resp.StatusCode)
	}
	if body, err := get(http.DefaultClient, plain); err != nil || body != "one" {
		t.Errorf("got %q, %v after an invalid configuration", body, err)
	}
	if resp, body := ask("PUT", "/v1/config", etag, two); resp.StatusCode != 200 {
		t.Fatalf("PUT gave %d %s", resp.StatusCode, body)
	}
	if body, err := get(http.DefaultClient, plain); err != nil || body != "two" {
		t.Errorf("got %q, %v after a new configuration", body, err)
	}
	if resp, body := ask("GET", "/v1/status", "", ""); resp.StatusCode != 200 {
		t.Errorf("status gave %d %s after a new configuration", resp.StatusCode, body)
	}

	// The API is never reachable on an app's address.
	req, _ := http.NewRequest("GET", "http://"+plain+"/v1/status", nil)
	req.Host = "localhost"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("the app's address gave %d for an admin path", resp.StatusCode)
	}
}
