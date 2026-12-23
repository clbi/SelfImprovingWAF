package autotls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// Pebble is Let's Encrypt's own small ACME server for tests. It is built with
// "go install pkg@version", which keeps it and its dependencies out of go.mod.
const pebble = "github.com/letsencrypt/pebble/v2/cmd/pebble@v2.10.3"

// TestPebble gets real certificates over the real protocol, with the authority
// connecting back to our listeners to validate each challenge.
func TestPebble(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs an ACME server")
	}
	t.Parallel()

	for _, tt := range []struct {
		name                string
		httpOpen, httpsOpen bool
	}{
		{"http-01", true, false},
		{"tls-alpn-01", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			plain, secure := listen(t), listen(t)
			validateHTTP, validateTLS := closedPort(t), closedPort(t)
			if tt.httpOpen {
				validateHTTP = port(plain)
			}
			if tt.httpsOpen {
				validateTLS = port(secure)
			}
			ca := startPebble(t, validateHTTP, validateTLS)

			domains := []string{"one.example.com", "two.example.com"}
			cfg := Config{
				Domains:      domains,
				StorageDir:   t.TempDir(),
				Email:        "admin@example.com",
				DirectoryURL: ca.directory,
				CAFile:       ca.rootFile,
				HTTPSPort:    port(secure),
				Logger:       slog.New(slog.NewTextHandler(t.Output(), nil)),
			}
			m, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.Proto, " ", r.Host) })
			// The listeners outlive the manager, as they do in a reload.
			var current atomic.Pointer[Manager]
			current.Store(m)
			serve(t, &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				current.Load().HTTPHandler(nil).ServeHTTP(w, r)
			})}, plain)
			tlsConfig := m.TLSConfig()
			tlsConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				return current.Load().GetCertificate(hello)
			}
			serve(t, &http.Server{Handler: app, TLSConfig: tlsConfig}, secure)

			if tt.httpOpen {
				stop := start(m)
				waitForCerts(t, m)
				stop()
			} else {
				// The first attempt uses http-01, which cannot work here. Rather
				// than wait a minute for the retry, make both attempts ourselves.
				for _, name := range domains {
					if _, err := m.issue(t.Context(), name, 0); err == nil {
						t.Fatal("http-01 succeeded with port 80 closed")
					}
					cert, err := m.issue(t.Context(), name, 1)
					if err != nil {
						t.Fatal(err)
					}
					if err := m.store.saveCert(name, cert); err != nil {
						t.Fatal(err)
					}
				}
				if err := m.SetDomains(nil); err != nil {
					t.Fatal(err)
				}
				if err := m.SetDomains(domains); err != nil {
					t.Fatal(err)
				}
			}
			if len(m.challenges.responses)+len(m.challenges.certs) != 0 {
				t.Error("answered challenges were not removed")
			}

			// Browse as a client that trusts only the test authority: plain HTTP
			// must end up at the app over HTTPS and HTTP/2.
			client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
				TLSClientConfig:   &tls.Config{RootCAs: ca.issuedRoots(t)},
				ForceAttemptHTTP2: true,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					_, p, _ := net.SplitHostPort(addr)
					return new(net.Dialer).DialContext(ctx, network, "127.0.0.1:"+p)
				},
			}}
			for _, name := range domains {
				resp, err := client.Get(fmt.Sprintf("http://%s:%d/", name, port(plain)))
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if want := fmt.Sprintf("HTTP/2.0 %s:%d", name, port(secure)); string(body) != want {
					t.Errorf("got %q, want %q", body, want)
				}
			}

			// A restart serves the same certificates without asking again.
			again, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range domains {
				a, _ := served(m, name)
				b, err := served(again, name)
				if err != nil || !a.Leaf.Equal(b.Leaf) {
					t.Errorf("%s: certificate changed over restart: %v", name, err)
				}
			}
			// And it can renew with the stored account key.
			current.Store(again)
			attempt := 0 // http-01 first
			if !tt.httpOpen {
				attempt = 1
			}
			if _, err := again.issue(t.Context(), domains[0], attempt); err != nil {
				t.Errorf("issue after restart: %v", err)
			}
		})
	}
}

func waitForCerts(t *testing.T, m *Manager) {
	t.Helper()
	for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		missing := 0
		for _, s := range m.Status() {
			if s.LastError != "" {
				t.Fatalf("%s: %s", s.Domain, s.LastError)
			}
			if s.NotAfter.IsZero() {
				missing++
			}
		}
		if missing == 0 {
			return
		}
	}
	t.Fatalf("no certificates in time: %+v", m.Status())
}

type pebbleServer struct {
	directory, management, rootFile string
	client                          *http.Client
}

func startPebble(t *testing.T, httpPort, tlsPort int) *pebbleServer {
	t.Helper()
	dir := t.TempDir()
	build := exec.Command("go", "install", pebble)
	build.Env = append(os.Environ(), "GOBIN="+dir, "GOFLAGS=")
	build.Dir = dir
	if out, err := build.CombinedOutput(); err != nil {
		if os.Getenv("CI") == "" {
			t.Skipf("cannot build Pebble (offline?): %v\n%s", err, out)
		}
		t.Fatalf("cannot build Pebble: %v\n%s", err, out)
	}

	cert := selfSigned(t, "localhost", day)
	both, err := encode(cert.PrivateKey, cert.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	file := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pemFile := file("localhost.pem", both)
	rootFile := file("root.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	api, management := closedPort(t), closedPort(t)
	config, err := json.Marshal(map[string]any{"pebble": map[string]any{
		"listenAddress":           fmt.Sprintf("127.0.0.1:%d", api),
		"managementListenAddress": fmt.Sprintf("127.0.0.1:%d", management),
		"certificate":             pemFile,
		"privateKey":              pemFile,
		"httpPort":                httpPort,
		"tlsPort":                 tlsPort,
		"retryAfter":              map[string]int{"authz": 1, "order": 1},
		"profiles":                map[string]any{"default": map[string]any{"description": "test", "validityPeriod": 7776000}},
	}})
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(filepath.Join(dir, "pebble"), "-strict", "-config", file("config.json", config), "-dnsserver", startDNS(t))
	cmd.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1", "PEBBLE_AUTHZREUSE=0")
	cmd.Stdout, cmd.Stderr = t.Output(), t.Output()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })

	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	p := &pebbleServer{
		directory:  fmt.Sprintf("https://localhost:%d/dir", api),
		management: fmt.Sprintf("https://localhost:%d", management),
		rootFile:   rootFile,
		client:     &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}},
	}
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		resp, err := p.client.Get(p.directory)
		if err == nil {
			resp.Body.Close()
			return p
		}
		if time.Now().After(deadline) {
			t.Fatalf("Pebble did not start: %v", err)
		}
	}
}

// issuedRoots returns the root that the certificates Pebble issues chain to.
func (p *pebbleServer) issuedRoots(t *testing.T) *x509.CertPool {
	t.Helper()
	resp, err := p.client.Get(p.management + "/roots/0")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		t.Fatalf("no root in %q", data)
	}
	return pool
}

// startDNS runs a DNS server that says every name lives at 127.0.0.1. Pebble
// queries over TCP, so that is all it speaks.
func startDNS(t *testing.T) string {
	t.Helper()
	l := listen(t)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				for answerDNS(conn) == nil {
				}
			}()
		}
	}()
	return l.Addr().String()
}

func answerDNS(conn net.Conn) error {
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return err
	}
	query := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, query); err != nil {
		return err
	}
	end := 12 // after the header comes the name, as length-prefixed labels
	for end < len(query) && query[end] != 0 {
		end += int(query[end]) + 1
	}
	end += 5 // zero label, type, class
	if end > len(query) {
		return errors.New("malformed query")
	}
	reply := append([]byte{query[0], query[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, query[12:end]...)
	if query[end-4] == 0 && query[end-3] == 1 { // type A
		reply[7] = 1
		reply = append(reply, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
	}
	_, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
	return err
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func port(l net.Listener) int { return l.Addr().(*net.TCPAddr).Port }

// closedPort returns a port that was free a moment ago.
func closedPort(t *testing.T) int {
	l := listen(t)
	defer l.Close()
	return port(l)
}

func serve(t *testing.T, s *http.Server, l net.Listener) {
	s.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	go func() {
		if s.TLSConfig != nil {
			s.ServeTLS(l, "", "")
		} else {
			s.Serve(l)
		}
	}()
	t.Cleanup(func() { s.Close() })
}
