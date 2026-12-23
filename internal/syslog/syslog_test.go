package syslog

import (
	"bufio"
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
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/events"
)

// authority issues certificates and writes them to a folder.
type authority struct {
	t    *testing.T
	dir  string
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newAuthority(t *testing.T) *authority {
	a := &authority{t: t, dir: t.TempDir()}
	a.cert, a.key = a.issue("ca", &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign})
	return a
}

func (a *authority) file(name string) string { return filepath.Join(a.dir, name+".pem") }

func (a *authority) issue(name string, template *x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey) {
	a.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		a.t.Fatal(err)
	}
	template.SerialNumber, _ = rand.Int(rand.Reader, big.NewInt(1<<62))
	template.NotBefore, template.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	parent, signer := a.cert, a.key
	if parent == nil {
		parent, signer = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		a.t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		a.t.Fatal(err)
	}
	for file, block := range map[string]*pem.Block{
		a.file(name): {Type: "CERTIFICATE", Bytes: der}, a.file(name + "-key"): {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(file, pem.EncodeToMemory(block), 0o600); err != nil {
			a.t.Fatal(err)
		}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		a.t.Fatal(err)
	}
	return cert, key
}

// listen starts a log server that requires a client certificate.
func (a *authority) listen(address string) net.Listener {
	a.t.Helper()
	cert, err := tls.LoadX509KeyPair(a.file("server"), a.file("server-key"))
	if err != nil {
		a.t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(a.cert)
	ln, err := tls.Listen("tcp", address, &tls.Config{
		Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert,
	})
	if err != nil {
		a.t.Fatal(err)
	}
	a.t.Cleanup(func() { ln.Close() })
	return ln
}

func accept(t *testing.T, ln net.Listener) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { conn.Close() })
	return conn, bufio.NewReader(conn)
}

func message(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	length, err := r.ReadString(' ')
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(length))
	if err != nil {
		t.Fatal(err)
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		t.Fatal(err)
	}
	return string(msg)
}

func setup(t *testing.T) (*authority, Config, net.Listener) {
	minWait, maxWait = 5*time.Millisecond, 20*time.Millisecond
	a := newAuthority(t)
	a.issue("server", &x509.Certificate{IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}})
	a.issue("client", &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	ln := a.listen("127.0.0.1:0")
	return a, Config{Address: ln.Addr().String(), AppName: "waf", CAFile: a.file("ca"),
		CertFile: a.file("client"), KeyFile: a.file("client-key")}, ln
}

var format = regexp.MustCompile(`^<(\d+)>1 \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z \S+ waf \d+ (\w+) - (\{.*\})$`)

func TestMessagesFollowTheStandard(t *testing.T) {
	_, cfg, ln := setup(t)
	list := events.NewLog()
	list.Add(events.Event{ID: "a", Type: events.RequestBlocked, ClientIP: "203.0.113.7", URI: "/å\n<x>"})
	s := Start(cfg, list, 0, slog.New(slog.DiscardHandler))
	defer s.Stop()
	_, r := accept(t, ln)
	list.Add(events.Event{Type: events.ScanStarted})

	m := format.FindStringSubmatch(message(t, r))
	if m == nil || m[1] != "132" || m[2] != "request_blocked" { // local0 and warning
		t.Fatalf("message = %q", m)
	}
	var e events.Event
	if err := json.Unmarshal([]byte(m[3]), &e); err != nil || e.ClientIP != "203.0.113.7" || e.URI != "/å\n<x>" {
		t.Errorf("event = %+v, %v", e, err)
	}
	if m := format.FindStringSubmatch(message(t, r)); m == nil || m[1] != "134" || m[2] != "scan_started" {
		t.Errorf("message = %q", m)
	}
}

func TestEventsWaitForTheServer(t *testing.T) {
	a, cfg, ln := setup(t)
	list := events.NewLog()
	add := func(id string) { list.Add(events.Event{ID: id, Type: events.RequestBlocked}) }
	expect := func(r *bufio.Reader, ids ...string) {
		t.Helper()
		for _, id := range ids {
			if msg := message(t, r); !strings.Contains(msg, fmt.Sprintf(`"id":"%s"`, id)) {
				t.Errorf("got %s, want %s", msg, id)
			}
		}
	}
	add("1")
	s := Start(cfg, list, 0, slog.New(slog.DiscardHandler))
	conn, r := accept(t, ln)
	expect(r, "1")

	// The server goes away while nothing is sent, and comes back.
	ln.Close()
	conn.Close()
	time.Sleep(50 * time.Millisecond)
	add("2")
	add("3")
	time.Sleep(50 * time.Millisecond)
	_, r = accept(t, a.listen(cfg.Address))
	expect(r, "2", "3")

	// The next sender goes on where this one stopped.
	if next := s.Stop(); next != 3 {
		t.Errorf("stopped at %d, want 3", next)
	}
}

func TestFinishSendsWhatIsLeft(t *testing.T) {
	_, cfg, ln := setup(t)
	list := events.NewLog()
	s := Start(cfg, list, 0, slog.New(slog.DiscardHandler))
	for range 250 {
		list.Add(events.Event{Type: events.Stopped})
	}
	count := make(chan int)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			count <- -1
			return
		}
		data, _ := io.ReadAll(conn)
		count <- strings.Count(string(data), `"waf_stopped"`)
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	s.Finish(ctx)
	if n := <-count; n != 250 {
		t.Errorf("the server got %d events, want 250", n)
	}
}

func TestShutdownDoesNotWaitForAServerThatIsGone(t *testing.T) {
	_, cfg, ln := setup(t)
	ln.Close()
	list := events.NewLog()
	list.Add(events.Event{Type: events.Stopped})
	s := Start(cfg, list, 0, slog.New(slog.DiscardHandler))
	start := time.Now()
	s.Finish(t.Context())
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("it took %s", d)
	}
}

func TestOnlyTheRightServerIsTrusted(t *testing.T) {
	_, cfg, ln := setup(t)
	cfg.CAFile = newAuthority(t).file("ca")
	list := events.NewLog()
	list.Add(events.Event{Type: events.Started})
	s := Start(cfg, list, 0, slog.New(slog.DiscardHandler))
	conn, _ := accept(t, ln)
	if err := conn.(*tls.Conn).Handshake(); err == nil {
		t.Error("the sender accepted a server from another authority")
	}
	if next := s.Stop(); next != 0 {
		t.Error("the event counts as sent")
	}
}

func TestTLSFilesAreChecked(t *testing.T) {
	_, cfg, _ := setup(t)
	if _, err := cfg.TLS(); err != nil {
		t.Error(err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.CAFile += ".missing" },
		func(c *Config) { c.CAFile = c.KeyFile },
		func(c *Config) { c.KeyFile = c.CAFile },
	} {
		bad := cfg
		change(&bad)
		if _, err := bad.TLS(); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}
