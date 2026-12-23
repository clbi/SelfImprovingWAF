package main

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCompare(t *testing.T) {
	roots := x509.NewCertPool()
	proxy := func(h http.HandlerFunc) side {
		secure, plain := httptest.NewTLSServer(h), httptest.NewServer(h)
		t.Cleanup(secure.Close)
		t.Cleanup(plain.Close)
		roots.AddCert(secure.Certificate())
		return side{http: plain.Listener.Addr().String(), https: secure.Listener.Addr().String()}
	}
	before := proxy(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Caddy")
		w.Header().Set("X-Frame-Options", "DENY")
		http.Redirect(w, r, "https://"+r.Host+"/login", http.StatusFound)
	})
	same := proxy(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Location", "https://"+r.Host+"/login") // without a body
		w.WriteHeader(http.StatusFound)
	})
	other := proxy(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			http.Redirect(w, r, "https://"+r.Host+"/login", http.StatusFound)
			return
		}
		http.Error(w, "untrusted proxy", http.StatusBadRequest)
	})

	run := func(after side, host string) (string, error) {
		var out strings.Builder
		err := comparison{before: before, after: after, paths: []string{"/"}, roots: roots}.run([]string{host}, &out)
		return out.String(), err
	}
	// The test certificate is for example.com.
	if out, err := run(same, "example.com"); err != nil || !strings.HasPrefix(out, "OK    example.com, certificate until ") {
		t.Errorf("equal proxies gave %v\n%s", err, out)
	}
	out, err := run(other, "example.com")
	for _, want := range []string{"https://example.com/: status 302 before, 400 now", "headers no longer sent: ", "X-Frame-Options"} {
		if err == nil || !strings.Contains(out, want) {
			t.Errorf("no %q in %v\n%s", want, err, out)
		}
	}
	gone := side{http: "127.0.0.1:1", https: "127.0.0.1:1"}
	if out, err := run(gone, "example.com"); err == nil || !strings.Contains(out, "no answer") {
		t.Errorf("a missing proxy gave %v\n%s", err, out)
	}
	// Both have the wrong certificate, but plain HTTP is the same.
	if out, err := run(same, "wrong.test"); err != nil {
		t.Errorf("a host without HTTPS gave %v\n%s", err, out)
	}
}

func TestCompareChecksItsFlags(t *testing.T) {
	if err := compare([]string{"-old", "192.0.2.1", "-new", "waf.internal"}, new(strings.Builder)); err == nil || !strings.Contains(err.Error(), "-new") {
		t.Errorf("got %v", err)
	}
}
