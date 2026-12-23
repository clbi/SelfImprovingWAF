package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/events"
)

func TestBlockingAVisitorBehindATrustedProxy(t *testing.T) {
	plain, admin, dir := freeAddr(t), freeAddr(t), t.TempDir()
	path := filepath.Join(dir, "waf.yaml")
	settings := fmt.Sprintf(`
listen: {http: '%s'}
admin: {listen: '%s'}
trusted_proxies: [127.0.0.1]
data_dir: '%s'
apps:
  - {name: shop, domains: [a.test], upstreams: ['%s'], scan: {enabled: false}, protection: {mode: off}}
`, plain, admin, filepath.Join(dir, "data"), app(t, says("hello")))
	if err := os.WriteFile(path, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	s := New(path, "test", io.Discard)
	if err := s.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Shutdown(context.Background()) })

	visit := func(visitor string) int {
		t.Helper()
		req, _ := http.NewRequest("GET", "http://"+plain+"/", nil)
		req.Host = "a.test"
		if visitor != "" {
			req.Header.Set("X-Forwarded-For", visitor)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	block := func(address string) int {
		t.Helper()
		resp, err := http.Post("http://"+admin+"/v1/blocks", "application/json", strings.NewReader(`{"address":"`+address+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if got := block("203.0.113.7"); got != http.StatusCreated {
		t.Fatalf("blocking gave %d", got)
	}
	if got := block("127.0.0.1"); got != http.StatusConflict {
		t.Errorf("blocking the proxy gave %d", got)
	}
	if resp, err := http.Post("http://"+admin+"/v1/blocks", "application/json", strings.NewReader(`{"path_prefix":"/.env"}`)); err != nil || resp.StatusCode != 201 {
		t.Fatalf("blocking a path gave %v, %v", resp, err)
	}
	check := func(when string) {
		t.Helper()
		for visitor, want := range map[string]int{"203.0.113.7": 403, "203.0.113.8": 200, "203.0.113.7, 203.0.113.8": 200, "": 200} {
			if got := visit(visitor); got != want {
				t.Errorf("%s, visitor %q got %d, want %d", when, visitor, got, want)
			}
		}
		// As sent, since a client would clean the path.
		if code, body := exchange(t, plain, "GET /x%2f../%2eEnv HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n"); code != 403 || !strings.Contains(body, "Reference: b_") {
			t.Errorf("%s, a blocked path gave %d %s", when, code, body)
		}
	}
	check("at first")
	if err := s.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	check("after a reload")
}

// writeCertificate creates a self-signed certificate for 127.0.0.1.
func writeCertificate(t *testing.T, certFile, keyFile string) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	template := &x509.Certificate{
		SerialNumber: serial, DNSNames: []string{"waf.internal", "localhost"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for file, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: der}, keyFile: {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(file, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

func TestAnotherSystemFollowsEventsOverTLS(t *testing.T) {
	token := strings.Repeat("s", 32)
	t.Setenv("WAF_TEST_SOC_TOKEN", token)
	plain, admin, dir := freeAddr(t), freeAddr(t), t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	roots := writeCertificate(t, certFile, keyFile)
	path := filepath.Join(dir, "waf.yaml")
	settings := fmt.Sprintf(`
listen: {http: '%s'}
admin:
  listen: '%s'
  allowed_hosts: [waf.internal]
  clients: [{name: soc, token: {env: WAF_TEST_SOC_TOKEN}}]
  tls: {cert: '%s', key: '%s'}
data_dir: '%s'
apps:
  - {name: shop, domains: [a.test], upstreams: ['%s'], scan: {enabled: false}}
`, plain, admin, certFile, keyFile, filepath.Join(dir, "data"), app(t, says("hello")))
	if err := os.WriteFile(path, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	s := New(path, "test", io.Discard)
	if err := s.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Shutdown(context.Background()) })

	call := func(method, path string, roots *x509.CertPool) (int, []byte, error) {
		client := &http.Client{Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{RootCAs: roots, ServerName: "waf.internal"},
		}}
		req, _ := http.NewRequest(method, "https://"+admin+path, nil)
		req.Host = "waf.internal"
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, body, nil
	}
	attack := func() {
		req, _ := http.NewRequest("GET", "http://"+plain+"/search?q=1%27+OR+%271%27%3D%271+UNION+SELECT+password+FROM+users--", nil)
		req.Host = "a.test"
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("the attack gave %d", resp.StatusCode)
		}
	}
	readEvents := func(cursor string, roots *x509.CertPool) (list []events.Event, next string) {
		t.Helper()
		status, body, err := call("GET", "/v1/events?app=shop"+cursor, roots)
		if err != nil || status != 200 {
			t.Fatalf("events gave %d %s %v", status, body, err)
		}
		var page struct {
			Items      []events.Event
			NextCursor string `json:"next_cursor"`
			Missed     bool
		}
		if err := json.Unmarshal(body, &page); err != nil || page.Missed {
			t.Fatalf("got %s, %v", body, err)
		}
		if strings.Contains(string(body), "password") {
			t.Error("an event has a value from the request")
		}
		return page.Items, page.NextCursor
	}

	attack()
	list, next := readEvents("", roots)
	if len(list) != 1 || list[0].Type != events.RequestBlocked || list[0].Source != events.SourceCoreRules ||
		list[0].ClientIP != "127.0.0.1" || list[0].URI != "/search" || list[0].VHost != "a.test" ||
		list[0].Status != 403 || list[0].UserAgent != "Mozilla/5.0" || list[0].RuleID == "" || list[0].ID == "" {
		t.Fatalf("events = %+v", list)
	}
	if status, _, _ := call("POST", "/v1/apps/shop/scan", roots); status != http.StatusForbidden {
		t.Errorf("a client that may only read started a scan: %d", status)
	}

	// A renewed certificate is used after a reload, and no event is lost.
	renewed := writeCertificate(t, certFile, keyFile)
	if err := s.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := call("GET", "/v1/status", roots); err == nil {
		t.Error("the old certificate is still in use")
	}
	attack()
	if list, _ := readEvents("&cursor="+next, renewed); len(list) != 1 {
		t.Errorf("got %d events after the reload, want only the new one", len(list))
	}

	// A broken certificate must not take the API down.
	if err := os.WriteFile(certFile, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(t.Context()); err == nil {
		t.Error("a broken certificate was accepted")
	}
	if status, _, err := call("GET", "/v1/status", renewed); status != 200 {
		t.Errorf("status gave %d %v after a failed reload", status, err)
	}
}
