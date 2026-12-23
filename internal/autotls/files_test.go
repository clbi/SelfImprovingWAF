package autotls

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// writePair stores cert like Caddy does, with the key in SEC 1 form.
func writePair(t *testing.T, dir, name string, cert *tls.Certificate) {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(dir, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for ext, block := range map[string]*pem.Block{
		".key": {Type: "EC PRIVATE KEY", Bytes: der},
		".crt": {Type: "CERTIFICATE", Bytes: cert.Certificate[0]},
	} {
		if err := os.WriteFile(filepath.Join(dir, name+ext), pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCertificatesFromFiles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		files := t.TempDir()
		writePair(t, files, "example.com", selfSigned(t, "example.com", 90*day))
		writePair(t, files, "wildcard_.example.com", selfSigned(t, "*.example.com", 90*day))
		m, err := New(Config{
			Domains: []string{"example.com"}, FileDomains: []string{"*.example.com"},
			CertDir: files, StorageDir: t.TempDir(), Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatal(err)
		}
		var issued atomic.Int32
		m.issue = func(_ context.Context, name string, _ int) (*tls.Certificate, error) {
			if name != "example.com" {
				t.Errorf("asked the authority about %q", name)
			}
			issued.Add(1)
			return selfSigned(t, name, 90*day), nil
		}
		m.Start()
		defer m.Close()

		until := func(host string) time.Time {
			t.Helper()
			cert, err := served(m, host)
			if err != nil {
				t.Fatal(err)
			}
			return cert.Leaf.NotAfter
		}
		start := time.Now()
		time.Sleep(59 * day)
		if n := issued.Load(); n != 0 {
			t.Errorf("asked for %d certificates while the files were fresh", n)
		}
		for _, host := range []string{"example.com", "b.example.com"} {
			if got := until(host); got.Sub(start).Round(day) != 90*day {
				t.Errorf("%s expires %v", host, got)
			}
		}
		if _, err := served(m, "x.b.example.com"); err == nil {
			t.Error("the wildcard matched two labels")
		}

		// The authority takes over an ordinary name, and a wildcard follows its file.
		writePair(t, files, "wildcard_.example.com", selfSigned(t, "*.example.com", 90*day))
		time.Sleep(2 * day)
		if n := issued.Load(); n != 1 {
			t.Errorf("asked for %d certificates when the file was due", n)
		}
		for _, host := range []string{"example.com", "b.example.com"} {
			if got := until(host); got.Sub(start) < 140*day {
				t.Errorf("%s was not renewed, expires %v", host, got)
			}
		}
	})
}

func TestUnusableCertificateFiles(t *testing.T) {
	dir := t.TempDir()
	writePair(t, dir, "a.example.com", selfSigned(t, "a.example.com", 90*day))
	writePair(t, dir, "b.example.com", selfSigned(t, "b.example.com", 90*day))
	if err := os.Remove(filepath.Join(dir, "b.example.com", "b.example.com.key")); err != nil {
		t.Fatal(err)
	}
	certs, err := LoadFiles(dir)
	if len(certs) != 1 || err == nil || !strings.Contains(err.Error(), "b.example.com.crt") {
		t.Errorf("got %d certificates and %v", len(certs), err)
	}
	if _, err := New(Config{CertDir: dir, StorageDir: t.TempDir()}); err == nil {
		t.Error("a broken certificate folder was accepted")
	}
	if _, err := LoadFiles(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing folder was accepted")
	}
}
