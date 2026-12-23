package server

import (
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/clbi/SelfImprovingWAF/internal/config"
)

func TestTrustedProxies(t *testing.T) {
	const domain, authority = "a.example.com", "https://127.0.0.1:1/directory"
	backend := app(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Header.Get("X-Forwarded-For"), " ", r.Header.Get("X-Forwarded-Proto"), " ", r.Header.Get("X-Real-IP"))
	})
	dir := t.TempDir()
	storeCertificate(t, dir, domain, authority)
	plain, secure := freeAddr(t), freeAddr(t)
	settings := func(trusted string) *config.Config {
		cfg, err := config.Parse(fmt.Appendf(nil, "listen: {http: '%s', https: '%s'}\nadmin: {enabled: false}\ndata_dir: '%s'\ntls: {directory_url: '%s'}\ntrusted_proxies: [%s]\n"+
			"apps:\n  - {name: a, domains: [%s, a.test], upstreams: ['%s'], scan: {enabled: false}, protection: {mode: off}}\n",
			plain, secure, dir, authority, trusted, domain, backend))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ask := func(host, proto string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", "http://"+plain+"/", nil)
		req.Host = host
		req.Header.Set("X-Forwarded-For", "6.6.6.6, 81.2.3.4")
		req.Header.Set("X-Forwarded-Proto", proto)
		req.Header.Set("X-Real-IP", "6.6.6.6")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	s := start(t, settings(""))
	if _, body := ask("a.test", "https"); body != "127.0.0.1 http 127.0.0.1" {
		t.Errorf("an unlisted proxy was believed: the app saw %q", body)
	}
	if status, _ := ask(domain, "https"); status != http.StatusPermanentRedirect {
		t.Errorf("an unlisted proxy avoided the redirect to HTTPS: status %d", status)
	}

	if err := s.apply(settings("127.0.0.0/8")); err != nil {
		t.Fatal(err)
	}
	if _, body := ask("a.test", "http"); body != "81.2.3.4 http 81.2.3.4" {
		t.Errorf("the app saw %q", body)
	}
	if status, body := ask(domain, "https"); status != http.StatusOK || body != "81.2.3.4 https 81.2.3.4" {
		t.Errorf("a visitor on HTTPS got %d %q", status, body)
	}
	if status, _ := ask(domain, "http"); status != http.StatusPermanentRedirect {
		t.Errorf("a visitor on HTTP got %d, want a redirect", status)
	}
}
