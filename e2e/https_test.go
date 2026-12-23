//go:build e2e

package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Pebble is Let's Encrypt's own small certificate authority for tests. Its
// companion is a DNS server that says that every name is this machine.
const pebble = "github.com/letsencrypt/pebble/v2/cmd/%s@v2.10.3"

// TestHTTPS gets a certificate from a local authority and uses the app over
// HTTPS.
func TestHTTPS(t *testing.T) {
	t.Parallel()
	protected := startApp(t)
	address := freeAddress(t)
	ca := startAuthority(t, address)
	w := startWAF(t, protected.address, settings{
		Domain: "shop.example.com",
		HTTP:   address,
		Global: fmt.Sprintf("tls: {directory_url: 'https://%s/dir', ca_file: /etc/waf/ca.pem}", ca.address),
		Files:  map[string][]byte{"ca.pem": ca.root},
	})
	plain := w.visitor(1)
	var serial string
	step(t, "a certificate is fetched", func(t *testing.T) {
		w.roots = ca.issued
		eventually(t, 30*time.Second, func() (err error) {
			serial, err = w.certificate()
			return err
		})
	})

	step(t, "plain HTTP leads to HTTPS", func(t *testing.T) {
		res, err := plain.client.Get(plain.base + "/rest/products/search?q=apple")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if got, want := res.Header.Get("Location"), "https://shop.example.com/rest/products/search?q=apple"; got != want {
			t.Errorf("%s to %q, want %q", res.Status, got, want)
		}
	})

	step(t, "visitors are served and attacks stopped over HTTPS", func(t *testing.T) {
		target.Visit(t, w.visitor(1), 0)
		a := target.Attacks[0]
		if status, _ := w.visitor(100).do(t, a.Method, a.Path, a.ContentType, []byte(a.Body)); status != http.StatusForbidden {
			t.Errorf("%s: got status %d, want 403", a.Name, status)
		}
	})

	step(t, "a restart keeps the certificate", func(t *testing.T) {
		w.restart(t, "TERM")
		again, err := w.certificate()
		if err != nil {
			t.Fatal(err)
		}
		if again != serial {
			t.Error("the WAF has another certificate after a restart")
		}
	})
}

// certificate connects as a visitor and returns the certificate's serial number.
func (w *waf) certificate() (string, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", w.https, &tls.Config{ServerName: w.domain, RootCAs: w.roots})
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.String(), nil
}

// authority is a certificate authority on this machine.
type authority struct {
	address string
	root    []byte         // PEM that clients of the authority must trust
	issued  *x509.CertPool // what visitors must trust
}

// startAuthority runs an authority that checks domains by asking httpAddress.
func startAuthority(t *testing.T, httpAddress string) *authority {
	t.Helper()
	// Borrow the certificate for 127.0.0.1 that comes with Go.
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	management := freeAddress(t)
	ca := &authority{
		address: freeAddress(t),
		root:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}),
		issued:  x509.NewCertPool(),
	}

	bin, dir := t.TempDir(), t.TempDir()
	for _, name := range []string{"pebble", "pebble-challtestsrv"} {
		install := exec.Command("go", "install", fmt.Sprintf(pebble, name))
		install.Dir = bin
		install.Env = append(os.Environ(), "GOBIN="+bin, "GOFLAGS=")
		if out, err := install.CombinedOutput(); err != nil {
			t.Fatalf("install %s: %v\n%s", name, err, out)
		}
	}

	key, err := x509.MarshalPKCS8PrivateKey(server.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	identity := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), ca.root...)
	_, port, _ := net.SplitHostPort(httpAddress)
	config := fmt.Appendf(nil, `{"pebble": {
		"listenAddress": %q, "managementListenAddress": %q,
		"certificate": "identity.pem", "privateKey": "identity.pem",
		"httpPort": %s, "tlsPort": 1,
		"profiles": {"default": {"description": "test", "validityPeriod": 7776000}}
	}}`, ca.address, management, port)
	if !json.Valid(config) {
		t.Fatalf("invalid configuration: %s", config)
	}
	for name, data := range map[string][]byte{"identity.pem": identity, "config.json": config} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	dns := freeAddress(t)
	run := func(name string, args ...string) {
		cmd := exec.Command(filepath.Join(bin, name), args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1")
		cmd.Stdout, cmd.Stderr = t.Output(), t.Output()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	}
	run("pebble-challtestsrv", "-defaultIPv4", "127.0.0.1", "-defaultIPv6", "", "-dnsserver", dns,
		"-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "", "-management", freeAddress(t))
	run("pebble", "-strict", "-config", "config.json", "-dnsserver", dns)

	eventually(t, 20*time.Second, func() error {
		res, err := server.Client().Get("https://" + management + "/roots/0")
		if err != nil {
			return err
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil {
			return err
		}
		if !ca.issued.AppendCertsFromPEM(data) {
			return fmt.Errorf("no root certificate in %q", data)
		}
		return nil
	})
	return ca
}
