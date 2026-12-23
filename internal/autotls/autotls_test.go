package autotls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/acme"
)

const day = 24 * time.Hour

// selfSigned makes a certificate for name that is valid from now.
func selfSigned(t *testing.T, name string, lifetime time.Duration) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		DNSNames:     []string{name},
		NotBefore:    now,
		NotAfter:     now.Add(lifetime),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := newCertificate([][]byte{der}, key)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func newManager(t *testing.T, dir string, domains ...string) *Manager {
	t.Helper()
	m, err := New(Config{Domains: domains, StorageDir: dir, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	m.issue = func(context.Context, string, int) (*tls.Certificate, error) {
		return nil, errors.New("unexpected issue")
	}
	return m
}

func served(m *Manager, name string) (*tls.Certificate, error) {
	return m.GetCertificate(&tls.ClientHelloInfo{ServerName: name, SupportedProtos: []string{"h2"}})
}

func TestRenewsWithAThirdOfTheLifetimeLeft(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newManager(t, t.TempDir(), "example.com")
		var issued atomic.Int32
		m.issue = func(_ context.Context, name string, _ int) (*tls.Certificate, error) {
			issued.Add(1)
			return selfSigned(t, name, 45*day), nil
		}
		m.Start()
		defer m.Close()

		synctest.Wait()
		first, err := served(m, "Example.COM")
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(30*day - time.Minute)
		synctest.Wait()
		if n := issued.Load(); n != 1 {
			t.Fatalf("issued %d certificates before renewal was due, want 1", n)
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		second, err := served(m, "example.com")
		if err != nil {
			t.Fatal(err)
		}
		if n := issued.Load(); n != 2 || first == second {
			t.Fatalf("issued %d certificates after renewal was due, want 2 and a new one served", n)
		}
	})
}

func TestBacksOffAndKeepsServingWhenRenewalFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		m := newManager(t, dir, "example.com")
		if err := m.store.saveCert("example.com", selfSigned(t, "example.com", 90*day)); err != nil {
			t.Fatal(err)
		}
		m = newManager(t, dir, "example.com")
		var attempts []int
		var times []time.Time
		m.issue = func(_ context.Context, _ string, attempt int) (*tls.Certificate, error) {
			attempts = append(attempts, attempt)
			times = append(times, time.Now())
			return nil, errors.New("authority is down")
		}
		m.Start()
		time.Sleep(60*day + 59*time.Minute)
		synctest.Wait()
		if _, err := served(m, "example.com"); err != nil {
			t.Errorf("old certificate not served: %v", err)
		}
		if s := m.Status()[0]; s.LastError != "authority is down" || s.Failures != 5 || s.NotAfter.IsZero() {
			t.Errorf("unexpected status %+v", s)
		}
		m.Close()
		if len(attempts) != 5 || attempts[4] != 4 {
			t.Fatalf("attempts %v, want five in the first hour", attempts)
		}
		if gap := times[4].Sub(times[3]); gap != 30*time.Minute {
			t.Errorf("fourth retry after %v, want 30m", gap)
		}
	})
}

func TestHonoursRetryAfter(t *testing.T) {
	limited := &acme.Error{
		StatusCode:  429,
		ProblemType: "urn:ietf:params:acme:error:rateLimited",
		Header:      http.Header{"Retry-After": {"7200"}},
	}
	if d := retryDelay(0, limited); d != 2*time.Hour {
		t.Errorf("delay %v, want 2h", d)
	}
	if d := retryDelay(100, errors.New("other")); d != time.Hour {
		t.Errorf("delay %v, want 1h", d)
	}
}

func TestRejectsCertificateThatIsAlreadyDue(t *testing.T) {
	m := newManager(t, t.TempDir())
	m.issue = func(_ context.Context, name string, _ int) (*tls.Certificate, error) {
		return selfSigned(t, name, -time.Hour), nil
	}
	if _, err := m.issueChecked(t.Context(), "example.com", 0); err == nil {
		t.Error("expired certificate accepted")
	}
}

func TestSetDomainsWhileRunning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newManager(t, t.TempDir(), "a.example", "b.example")
		m.issue = func(ctx context.Context, name string, _ int) (*tls.Certificate, error) {
			if name == "b.example" { // hangs until removed
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return selfSigned(t, name, 90*day), nil
		}
		m.Start()
		defer m.Close()
		synctest.Wait()
		before, err := served(m, "a.example")
		if err != nil {
			t.Fatal(err)
		}

		if err := m.SetDomains([]string{"a.example", "c.example", "*.example"}); err == nil {
			t.Error("wildcard accepted")
		}
		if len(m.Status()) != 2 {
			t.Error("a rejected update changed the domains")
		}

		if err := m.SetDomains([]string{"a.example", "c.example"}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if after, _ := served(m, "a.example"); after != before {
			t.Error("the domain that stayed lost its certificate")
		}
		if _, err := served(m, "b.example"); err == nil {
			t.Error("removed domain still served")
		}
		if _, err := served(m, "c.example"); err != nil {
			t.Errorf("added domain not served: %v", err)
		}
	})
}

func TestReplacingTheManager(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		var orders atomic.Int32
		issue := func(_ context.Context, name string, _ int) (*tls.Certificate, error) {
			orders.Add(1)
			if name == "bad.example" {
				return nil, errors.New("unreachable")
			}
			return selfSigned(t, name, 90*day), nil
		}
		replace := func(old *Manager, domains ...string) *Manager {
			m, err := New(Config{Domains: domains, StorageDir: dir, Previous: old, Logger: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatal(err)
			}
			m.issue = issue
			return m
		}

		first := replace(nil, "good.example", "bad.example")
		first.Start()
		synctest.Wait()
		cert, err := served(first, "good.example")
		if err != nil {
			t.Fatal(err)
		}

		// A replacement that is discarded leaves the original running.
		replace(first, "good.example").Close()
		time.Sleep(61 * time.Second)
		synctest.Wait()
		if n := orders.Load(); n != 3 {
			t.Fatalf("%d orders, want 3: one good, one bad and one retry", n)
		}

		second := replace(first, "good.example", "bad.example", "new.example")
		if got, _ := served(second, "good.example"); got != cert {
			t.Error("certificate not available before Start")
		}
		second.Start()
		defer second.Close()
		first.Close() // harmless twice
		synctest.Wait()
		if n := orders.Load(); n != 4 {
			t.Errorf("%d orders, want 4: only the new domain may add one", n)
		}
		if s := second.Status()[0]; s.Domain != "bad.example" || s.Failures != 2 {
			t.Errorf("retry schedule lost: %+v", s)
		}
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if n := orders.Load(); n != 5 {
			t.Errorf("%d orders, want 5: the retry must happen once, in the new manager", n)
		}
	})
}

func TestStorage(t *testing.T) {
	dir := t.TempDir()
	m := newManager(t, dir)
	want := selfSigned(t, "example.com", 90*day)
	if err := m.store.saveCert("example.com", want); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(m.store.certPath("example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("certificate file has mode %v", info.Mode())
	}

	got, err := served(newManager(t, dir, "example.com"), "example.com")
	if err != nil || !got.Leaf.Equal(want.Leaf) {
		t.Errorf("stored certificate not served after restart: %v", err)
	}

	// Another authority must not see it.
	other, err := New(Config{Domains: []string{"example.com"}, StorageDir: dir, DirectoryURL: "https://other.example/dir"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := served(other, "example.com"); err == nil {
		t.Error("certificate shared between authorities")
	}

	// A damaged file counts as missing.
	if err := os.WriteFile(m.store.certPath("example.com"), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := newManager(t, dir, "example.com").Status()[0]; !s.NotAfter.IsZero() || !s.NextAttempt.IsZero() {
		t.Errorf("damaged certificate used: %+v", s)
	}

	key1, err := m.store.accountKey()
	if err != nil {
		t.Fatal(err)
	}
	key2, err := m.store.accountKey()
	if err != nil {
		t.Fatal(err)
	}
	if !key1.(*ecdsa.PrivateKey).Equal(key2) {
		t.Error("account key not reused")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*", "certs", ".*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM":     "example.com",
		"example.com.":    "example.com",
		"räksmörgås.se":   "xn--rksmrgs-5wao1o.se",
		"*.example.com":   "",
		"192.0.2.1":       "",
		"::1":             "",
		"":                "",
		"../etc/passwd":   "",
		"a..example":      "",
		"example.com:443": "",
		"a b.example":     "",
	} {
		got, err := normalize(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("normalize(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestHTTPHandler(t *testing.T) {
	m := newManager(t, t.TempDir(), "example.com")
	defer m.challenges.addResponse("token", "token.thumbprint")()
	other := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	for _, tt := range []struct {
		method, host, uri string
		port              int
		status            int
		want              string // location or body
	}{
		{"GET", "example.com", "/a%2Fb?c=d", 443, 308, "https://example.com/a%2Fb?c=d"},
		{"POST", "EXAMPLE.com:80", "/", 443, 308, "https://example.com/"},
		{"GET", "example.com:8080", "/x", 8443, 308, "https://example.com:8443/x"},
		{"GET", "example.com", "//evil.example/", 443, 308, "https://example.com//evil.example/"},
		{"OPTIONS", "example.com", "*", 443, 308, "https://example.com/"},
		{"GET", "other.example", "/", 443, http.StatusTeapot, ""},
		{"GET", "example.com", "/.well-known/acme-challenge/token", 443, 200, "token.thumbprint"},
		{"GET", "example.com", "/.well-known/acme-challenge/nope", 443, 308, "https://example.com/.well-known/acme-challenge/nope"},
		{"GET", "example.com", "/.well-known/acme-challenge/", 443, 308, "https://example.com/.well-known/acme-challenge/"},
	} {
		m.httpsPort = tt.port
		r := httptest.NewRequest(tt.method, tt.uri, nil)
		r.Host = tt.host
		w := httptest.NewRecorder()
		m.HTTPHandler(other).ServeHTTP(w, r)
		got := w.Header().Get("Location")
		if tt.status == 200 {
			got = strings.TrimSpace(w.Body.String())
		}
		if w.Code != tt.status || got != tt.want {
			t.Errorf("%s %s%s: %d %q, want %d %q", tt.method, tt.host, tt.uri, w.Code, got, tt.status, tt.want)
		}
	}
}
