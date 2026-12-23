package server

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/appmap"
	"github.com/clbi/SelfImprovingWAF/internal/rules"
	"github.com/clbi/SelfImprovingWAF/internal/scanner"
)

// exchange sends a request exactly as written and returns the answer.
func exchange(t *testing.T, addr, raw string) (int, string) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(conn, raw)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		return resp.StatusCode, ""
	}
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// TestHeadersThatWouldMisleadTheApp covers headers that make the app see
// another request than the one that was inspected.
func TestHeadersThatWouldMisleadTheApp(t *testing.T) {
	backend := app(t, func(w http.ResponseWriter, r *http.Request) {
		if u := r.Header.Get("Upgrade"); u != "" {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", u)
			conn.Close()
			return
		}
		for name, values := range r.Header {
			fmt.Fprintf(w, "%s=%s\n", name, strings.Join(values, ","))
		}
	})
	addr := freeAddr(t)
	start(t, parse(t, addr, "upstreams: ['"+backend+"'], scan: {enabled: false}, headers: {request: {set: {X-Gate: secret}}}"))
	send := func(headers string) (int, string) {
		return exchange(t, addr, "GET / HTTP/1.1\r\nHost: a.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n"+headers+"\r\n")
	}

	for _, h := range []string{"X-Original-URL: /admin", "X-Rewrite-Url: /admin", "X_Original_URL: /admin", "X_Forwarded_For: 10.0.0.1"} {
		if code, body := send("Connection: close\r\n" + h + "\r\n"); code != 200 || strings.Contains(body, "/admin") || strings.Contains(body, "10.0.0.1") {
			t.Errorf("%s reached the app: %d %s", h, code, body)
		}
	}
	if _, body := send("Connection: close, X-Gate\r\n"); !strings.Contains(body, "X-Gate=secret") {
		t.Errorf("a visitor removed a header that the WAF adds: %s", body)
	}
	// A tunnel to an app that speaks HTTP/2 would carry requests past the WAF.
	if code, _ := send("Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n"); code == http.StatusSwitchingProtocols {
		t.Error("the app and the visitor switched to another protocol")
	}
	if code, _ := send("Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"); code != http.StatusSwitchingProtocols {
		t.Errorf("a WebSocket gave %d", code)
	}
}

func TestUpstreamPathCannotBeLeft(t *testing.T) {
	backend := app(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.URL.Path) })
	addr := freeAddr(t)
	start(t, parse(t, addr, "upstreams: ['"+backend+"/public'], scan: {enabled: false}, protection: {mode: off}"))
	for path, want := range map[string]int{"/a": 200, "/../secret": 400, "/%2e%2e/secret": 400, "/a/..%2f..%2fsecret": 400, "/a..b": 200} {
		if code, body := exchange(t, addr, "GET "+path+" HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n"); code != want {
			t.Errorf("%s gave %d %s", path, code, body)
		}
	}
}

func TestEventsArriveOneByOne(t *testing.T) {
	more := make(chan struct{})
	addr := freeAddr(t)
	start(t, parse(t, addr, "upstreams: ['"+app(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: 1\n\n")
		w.(http.Flusher).Flush()
		<-more
	})+"'], scan: {enabled: false}"))
	defer close(more)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); line != "data: 1\n" {
		t.Errorf("got %q, %v", line, err)
	}
}

func TestBodyWithoutTypeIsInspected(t *testing.T) {
	addr := freeAddr(t)
	start(t, parse(t, addr, "upstreams: ['"+app(t, says("ok"))+"'], scan: {enabled: false}"))
	body := `{"q": "1' UNION SELECT password FROM users-- -"}`
	code, _ := exchange(t, addr, fmt.Sprintf("POST / HTTP/1.1\r\nHost: a.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
	if code < 400 {
		t.Errorf("an attack in a body without a type gave %d", code)
	}
}

func TestSlowBodyIsCutOff(t *testing.T) {
	defer func(d time.Duration) { bodyGrace = d }(bodyGrace)
	bodyGrace = 100 * time.Millisecond
	addr := freeAddr(t)
	start(t, parse(t, addr, "upstreams: ['"+app(t, func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		time.Sleep(3 * bodyGrace) // a slow answer is not a slow body
		if r.Context().Err() == nil {
			io.WriteString(w, "ok")
		}
	})+"'], scan: {enabled: false}"))

	head := "POST / HTTP/1.1\r\nHost: a.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nContent-Type: application/json\r\nConnection: close\r\n"
	if code, body := exchange(t, addr, head+"Content-Length: 2\r\n\r\n{}"); code != 200 || body != "ok" {
		t.Errorf("a normal body gave %d %s", code, body)
	}
	began := time.Now()
	if code, _ := exchange(t, addr, head+"Content-Length: 100\r\n\r\n{"); code < 400 || time.Since(began) > 5*time.Second {
		t.Errorf("a body that never came gave %d after %s", code, time.Since(began))
	}
}

// TestOtherReadingsOfAPath covers addresses that some servers treat like the
// one that a rule is about.
func TestOtherReadingsOfAPath(t *testing.T) {
	for _, path := range []string{"/a/..;/admin", "/%2e%2e;x/admin", "/%252e%252e/admin", "/x%252fadmin"} {
		req, err := (ruleSource{}).Parse("a", httptest.NewRequest("GET", path, nil))
		if err != nil || !req.Ambiguous || req.Loose[len(req.Loose)-1].Text != "admin" {
			t.Errorf("%s was read as %+v, %v", path, req, err)
		}
	}
	for path, want := range map[string]string{"/%2561dmin": "admin", "//admin;x=1": "admin", "/x/./7;jsessionid=1": "7"} {
		req, _ := (ruleSource{}).Parse("a", httptest.NewRequest("GET", path, nil))
		if req.Ambiguous || req.Incomplete || req.Loose == nil || req.Loose[len(req.Loose)-1].Text != want {
			t.Errorf("%s was read as %+v", path, req)
		}
	}
	if req, _ := (ruleSource{}).Parse("a", httptest.NewRequest("GET", "/sale/50%25", nil)); req.Ambiguous || req.Loose != nil {
		t.Errorf("an ordinary percent sign gave %+v", req)
	}
}

func TestOpaqueBodiesCountAsFields(t *testing.T) {
	image := &appmap.Evidence{Confirmed: true, Sources: 5}
	e := learnedEndpoint("PUT", "/photo")
	e.Behaviour.RequestTypes = map[string]*appmap.Evidence{"image/png": image, "application/json": image, "text/xml": {Sources: 1}}
	snap := ruleSnapshot(&appmap.Map{Endpoints: []*appmap.Endpoint{e}})
	var known []string
	for _, f := range snap.Endpoints[0].Fields {
		known = append(known, f.Name)
	}
	if want := []string{"{image/png}"}; !slices.Equal(known, want) {
		t.Errorf("fields = %q, want %q", known, want)
	}

	r := httptest.NewRequest("PUT", "/photo", strings.NewReader("<role>admin</role>"))
	r.Header.Set("Content-Type", "text/xml")
	req, err := ruleSource{}.Parse("a", r)
	if err != nil || len(req.Fields) != 1 || req.Fields[0].Name != "{text/xml}" || req.Fields[0].In != rules.InBody {
		t.Errorf("request = %+v, %v", req, err)
	}
	if ex := ruleExample(appmap.Example{Method: "PUT", Path: "/photo", MediaType: "image/png"}); len(ex.Request.Fields) != 1 || ex.Request.Fields[0].Name != "{image/png}" {
		t.Errorf("example = %+v", ex.Request)
	}
}

// TestVisitorsCannotPauseRules covers pages whose content visitors decide, and
// that the scanner sees change without the app being updated.
func TestVisitorsCannotPauseRules(t *testing.T) {
	m := &appmap.Map{Endpoints: []*appmap.Endpoint{
		{Method: "GET", Path: "/users/{id}"}, {Method: "GET", Path: "/about"}, {Method: "GET", Path: "/assets/{file}.js"},
	}}
	buy := func(_, path string) []rules.Endpoint {
		if path == "/about" || path == "/users/8" {
			return []rules.Endpoint{{Method: "POST", Path: "/buy"}}
		}
		return nil
	}
	got := updateChanges("shop", m, buy, []scanner.Change{
		{Path: "/users/7", Kind: scanner.ChangeRemoved},
		{Path: "/users/7", Kind: scanner.ChangeModified, Parts: []scanner.Part{scanner.PartStatus, scanner.PartForms}},
		{Path: "/uploads/mine.pdf", Kind: scanner.ChangeRemoved},
		{Path: "/new", Kind: scanner.ChangeAdded},
	})
	if len(got) != 0 {
		t.Errorf("changes to visitors' own pages count as updates: %+v", got)
	}
	got = updateChanges("shop", m, buy, []scanner.Change{
		{Path: "/about", Kind: scanner.ChangeRemoved},
		{Path: "/users/8", Kind: scanner.ChangeModified, Parts: []scanner.Part{scanner.PartStatus, scanner.PartForms}},
		{Path: "/assets/app.js", Kind: scanner.ChangeModified, Parts: []scanner.Part{scanner.PartBody}},
	})
	if len(got) != 3 || !slices.Equal(got[1].Parts, []string{rules.PartForms}) || len(got[1].Forms) != 1 {
		t.Errorf("changes = %+v", got)
	}
}
