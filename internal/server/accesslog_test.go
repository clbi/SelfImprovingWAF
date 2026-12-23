package server

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/config"
	"github.com/clbi/SelfImprovingWAF/internal/events"
)

// logServer passes on what it receives from all its connections.
func logServer(t *testing.T, certFile, keyFile string) (address string, received chan events.Event) {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	received = make(chan events.Event, 50_000)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for r := bufio.NewReader(conn); ; {
					length, err := r.ReadString(' ')
					if err != nil {
						return
					}
					n, _ := strconv.Atoi(strings.TrimSpace(length))
					msg := make([]byte, n)
					if _, err := io.ReadFull(r, msg); err != nil {
						return
					}
					var e events.Event
					if err := json.Unmarshal(msg[strings.Index(string(msg), "{"):], &e); err != nil {
						t.Errorf("%v in %s", err, msg)
					}
					received <- e
				}
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return "localhost:" + port, received
}

func TestAccessLogAsSyslog(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeCertificate(t, certFile, keyFile)
	server, received := logServer(t, certFile, keyFile)
	addr := freeAddr(t)
	gone := "http://" + freeAddr(t)
	backend := app(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
		}
	})
	parse := func(mode string) *config.Config {
		t.Helper()
		cfg, err := config.Parse(fmt.Appendf(nil, `
listen: {http: '%s'}
admin: {enabled: false}
data_dir: '%s'
syslog: {address: '%s', ca: '%s'%s}
apps:
  - {name: shop, domains: ['*.shop.test'], upstreams: ['%s'], scan: {enabled: false}}
  - {name: gone, domains: [gone.test], upstreams: ['%s'], scan: {enabled: false}}
`, addr, dataDir, server, certFile, mode, backend, gone))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	send := func(host, target string) {
		t.Helper()
		exchange(t, addr, "GET "+target+" HTTP/1.1\r\nHost: "+host+"\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n")
	}
	next := func() events.Event {
		t.Helper()
		select {
		case e := <-received:
			return e
		case <-time.After(10 * time.Second):
			t.Fatal("nothing was sent")
			panic("unreachable")
		}
	}

	s := start(t, parse(", access_log: errors"))
	send("www.shop.test", "/")
	send("www.shop.test", "/users/bo@example.org?token=secret")
	if e := next(); e.Type != events.Request || e.App != "shop" || e.Status != 404 || e.ClientIP != "127.0.0.1" || e.Method != "GET" ||
		e.VHost != "www.shop.test" || e.URI != "/users/{email}" || e.UserAgent != "Mozilla/5.0" || e.Severity != events.Info {
		t.Errorf("event = %+v", e)
	}
	send("gone.test", "/")
	if e := next(); e.App != "gone" || e.Status != 502 {
		t.Errorf("event = %+v", e)
	}
	send("203.0.113.1", "/")
	if e := next(); e.App != "" || e.Status != 421 {
		t.Errorf("event = %+v", e)
	}

	if err := s.apply(parse(", access_log: all")); err != nil {
		t.Fatal(err)
	}
	send("www.shop.test", "/")
	if e := next(); e.Status != 200 {
		t.Errorf("event = %+v", e)
	}

	// Off is the default. A blocked request is still an event.
	if err := s.apply(parse("")); err != nil {
		t.Fatal(err)
	}
	send("www.shop.test", "/nowhere")
	send("www.shop.test", "/?q=%27%20OR%201%3D1--%20-")
	if e := next(); e.Type != events.RequestBlocked {
		t.Errorf("event = %+v", e)
	}
	if page, err := s.services.events.Page("", "", 100); err != nil || len(page.Items) != 1 {
		t.Errorf("requests are among the events: %+v, %v", page, err)
	}
}

// TestManyRequestsDoNotPushOutEvents fills the access log while no server
// answers.
func TestManyRequestsDoNotPushOutEvents(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeCertificate(t, certFile, keyFile)
	parse := func(server string) *config.Config {
		t.Helper()
		cfg, err := config.Parse(fmt.Appendf(nil, `
listen: {http: '%s'}
admin: {enabled: false}
data_dir: '%s'
syslog: {address: '%s', ca: '%s', access_log: all}
apps: [{name: shop, domains: [a.test], upstreams: ['%s'], scan: {enabled: false}}]
`, freeAddr(t), dataDir, server, certFile, app(t, says("hello"))))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	s := start(t, parse(freeAddr(t)))
	s.services.events.Add(events.Event{ID: "important", Type: events.RequestBlocked})
	const many = 25_000
	for range many {
		s.services.requests.list.Add(events.Event{Type: events.Request})
	}
	server, received := logServer(t, certFile, keyFile)
	if err := s.apply(parse(server)); err != nil {
		t.Fatal(err)
	}
	requests, found := 0, false
	for timeout := time.After(10 * time.Second); !found || requests < 10_000; {
		select {
		case e := <-received:
			found = found || e.ID == "important"
			if e.Type == events.Request {
				requests++
			}
		case <-timeout:
			t.Fatalf("got %d requests, and the event: %v", requests, found)
		}
	}
}
