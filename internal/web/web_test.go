package web

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func do(h http.Handler, method, target string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://site.test/", nil)
	path, query, _ := strings.Cut(target, "?")
	r.URL.Path, r.URL.RawQuery = path, query
	for i := 0; i < len(header); i += 2 {
		r.Header.Add(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func site(t *testing.T) string {
	t.Helper()
	outside := t.TempDir()
	root := t.TempDir()
	for name, content := range map[string]string{
		"index.html": "home", "app.js": "js", "docs/index.html": "docs", "empty/x.txt": "x",
		".env": "secret", ".git/config": "secret", ".well-known/security.txt": "contact", "a/.hidden/f": "secret",
	} {
		file := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(file), 0o755)
		if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(outside, "passwd"), []byte("secret"), 0o644)
	if err := os.Symlink(filepath.Join(outside, "passwd"), filepath.Join(root, "leak")); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestStatic(t *testing.T) {
	s, err := NewStatic(StaticConfig{Root: site(t), CacheControl: "max-age=60"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, c := range []struct {
		path string
		code int
		body string
	}{
		{"/", 200, "home"}, {"/app.js", 200, "js"}, {"/docs/", 200, "docs"},
		{"/.well-known/security.txt", 200, "contact"},
		{"/docs", 301, ""}, {"/empty/", 404, ""}, {"/empty", 404, ""}, {"/app.js/", 404, ""},
		{"/.env", 404, ""}, {"/.git/config", 404, ""}, {"/a/.hidden/f", 404, ""},
		{"/leak", 404, ""}, {"/../../etc/passwd", 404, ""}, {"/a\x00b", 404, ""},
	} {
		w := do(s, "GET", c.path)
		if w.Code != c.code || (c.body != "" && w.Body.String() != c.body) || strings.Contains(w.Body.String(), "secret") {
			t.Errorf("%q: got %d %q", c.path, w.Code, w.Body)
		}
	}
	if got := do(s, "GET", "/docs?a=1").Header().Get("Location"); got != "./docs/?a=1" {
		t.Errorf("Location = %q", got)
	}
	if w := do(s, "POST", "/"); w.Code != 405 {
		t.Errorf("POST = %d", w.Code)
	}
	w := do(s, "GET", "/app.js")
	if w.Header().Get("Cache-Control") != "max-age=60" {
		t.Error("Cache-Control is missing")
	}
	if w := do(s, "GET", "/app.js", "If-None-Match", w.Header().Get("ETag")); w.Code != 304 {
		t.Errorf("matching ETag = %d", w.Code)
	}
	if w := do(s, "GET", "/app.js", "Range", "bytes=1-1"); w.Code != 206 || w.Body.String() != "s" {
		t.Errorf("range = %d %q", w.Code, w.Body)
	}
}

func TestStaticFallback(t *testing.T) {
	s, err := NewStatic(StaticConfig{Root: site(t), Fallback: "/index.html"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, path := range []string{"/some/route", "/.env"} {
		if w := do(s, "GET", path); w.Code != 200 || w.Body.String() != "home" {
			t.Errorf("%s: got %d %q", path, w.Code, w.Body)
		}
	}
}

func TestCompress(t *testing.T) {
	c, err := NewCompress(CompressConfig{})
	if err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("hello ", 1000)
	serve := func(body string, header ...string) http.Handler {
		return c.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for i := 0; i < len(header); i += 2 {
				w.Header().Set(header[i], header[i+1])
			}
			for i := 0; i < len(body); i += 100 { // many small writes
				io.WriteString(w, body[i:min(i+100, len(body))])
			}
		}))
	}

	w := do(serve(big, "Content-Type", "text/html", "ETag", `"x"`, "Content-Length", "6000"), "GET", "/", "Accept-Encoding", "br, gzip;q=0.5")
	h := w.Header()
	if h.Get("Content-Encoding") != "gzip" || h.Get("Content-Length") != "" || h.Get("ETag") != `W/"x"` || h.Get("Vary") != "Accept-Encoding" {
		t.Errorf("headers = %v", h)
	}
	gz, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(gz); err != nil || string(got) != big {
		t.Errorf("body differs: %v", err)
	}

	for name, c := range map[string]struct {
		h      http.Handler
		accept string
		body   string
	}{
		"not accepted":    {serve(big, "Content-Type", "text/html"), "", big},
		"refused":         {serve(big, "Content-Type", "text/html"), "gzip;q=0, *", big},
		"small":           {serve("hi", "Content-Type", "text/html"), "gzip", "hi"},
		"image":           {serve(big, "Content-Type", "image/png"), "gzip", big},
		"events":          {serve(big, "Content-Type", "text/event-stream"), "gzip", big},
		"already encoded": {serve(big, "Content-Type", "text/html", "Content-Encoding", "br"), "gzip", big},
		"no-transform":    {serve(big, "Content-Type", "text/html", "Cache-Control", "no-transform"), "gzip", big},
	} {
		w := do(c.h, "GET", "/", "Accept-Encoding", c.accept)
		if w.Header().Get("Content-Encoding") == "gzip" || w.Body.String() != c.body {
			t.Errorf("%s: was changed: %v", name, w.Header())
		}
	}
	if w := do(serve(big), "GET", "/", "Accept-Encoding", "gzip"); w.Header().Get("Content-Encoding") != "gzip" ||
		!strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		t.Errorf("sniffed: %v", w.Header())
	}
}

func TestCompressKeepsStreaming(t *testing.T) {
	c, _ := NewCompress(CompressConfig{})
	release := make(chan struct{})
	s := httptest.NewServer(c.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "first")
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
		}
		<-release
		io.WriteString(w, "second")
	})))
	defer s.Close()
	res, err := http.Get(s.URL) // the client adds and removes gzip itself
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	first := make([]byte, 5)
	if _, err := io.ReadFull(res.Body, first); err != nil || string(first) != "first" || !res.Uncompressed {
		t.Errorf("got %q, %v, compressed = %v", first, err, res.Uncompressed)
	}
	close(release)
	if rest, _ := io.ReadAll(res.Body); string(rest) != "second" {
		t.Errorf("rest = %q", rest)
	}
}

func TestRedirects(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "app") })
	rs, err := NewRedirects([]Redirect{
		{Path: "/old", To: "/new", Status: 301},
		{Path: "/blog/*", To: "https://blog.test/{rest}"},
		{Path: "/move/*", To: "/{rest}"},
		{Path: "/tls/*", To: "https://{host}{uri}", Status: 308},
		{Path: "/find", To: "/{query}"},
		{Path: "//*", To: "{uri}"},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := rs.Wrap(next)
	for _, c := range []struct {
		path string
		code int
		to   string
	}{
		{"/old", 301, "/new"},
		{"/old?a=1", 301, "/new"},
		{"/older", 200, ""},
		{"/blog/a b/c", 302, "https://blog.test/a%20b/c"},
		{"/blog", 302, "https://blog.test/"},
		{"/blogs", 200, ""},
		{"/tls/x?a=1", 308, "https://site.test/tls/x?a=1"},
		// None of these may lead to another host.
		{"/move//evil.test", 302, "/evil.test"},
		{`/move/\evil.test`, 302, "/%5Cevil.test"},
		{"//evil.test", 302, "/evil.test"},
		{"/find?/evil.test", 302, "/evil.test"},
	} {
		w := do(h, "GET", c.path)
		if w.Code != c.code || w.Header().Get("Location") != c.to {
			t.Errorf("%s: got %d %q", c.path, w.Code, w.Header().Get("Location"))
		}
	}
}

func TestInvalidRedirects(t *testing.T) {
	for _, r := range []Redirect{
		{Path: "old", To: "/"}, {Path: "/a*b", To: "/"}, {Path: "/a", To: ""}, {Path: "/a", To: "new"},
		{Path: "/a", To: "/", Status: 200}, {Path: "/a", To: "/{rest}"}, {Path: "/a", To: "/{nope}"},
		{Path: "/a/*", To: "https://b.test{rest}"}, {Path: "/a/*", To: "https://{rest}"},
		{Path: "/a", To: "https://b.test{query}"}, {Path: "/a", To: "javascript:alert(1)"},
		{Path: "/a", To: "/x\r\nSet-Cookie: a=b"}, {Path: "/a/*", To: "{rest}"}, {Path: "/a", To: "//{query}"},
		{Path: "/a/*", To: "//{rest}"},
	} {
		if _, err := NewRedirects([]Redirect{r}); err == nil {
			t.Errorf("accepted %+v", r)
		}
	}
}

func TestHeaders(t *testing.T) {
	hs, err := NewHeaders(HeadersConfig{
		Request:  HeaderChanges{Remove: []string{"x-secret"}, Set: map[string]string{"X-App": "1"}},
		Response: HeaderChanges{Remove: []string{"Server"}, Set: map[string]string{"X-Frame-Options": "DENY"}, Add: map[string]string{"Vary": "Origin"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, answer := range map[string]func(http.ResponseWriter){
		"write":  func(w http.ResponseWriter) { io.WriteString(w, "x") },
		"status": func(w http.ResponseWriter) { w.WriteHeader(404) },
		"flush":  func(w http.ResponseWriter) { http.NewResponseController(w).Flush() },
		"copy":   func(w http.ResponseWriter) { io.Copy(w, strings.NewReader("x")) },
		"silent": func(w http.ResponseWriter) {},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("X-Secret", "s")
		w := httptest.NewRecorder()
		hs.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Secret") != "" || r.Header.Get("X-App") != "1" {
				t.Errorf("%s: request headers = %v", name, r.Header)
			}
			w.Header().Set("Server", "app")
			w.Header().Set("X-Frame-Options", "ALLOW")
			w.Header().Set("Vary", "Cookie")
			answer(w)
		})).ServeHTTP(w, r)
		h := w.Result().Header
		if h.Get("Server") != "" || h.Get("X-Frame-Options") != "DENY" || strings.Join(h["Vary"], ",") != "Cookie,Origin" {
			t.Errorf("%s: response headers = %v", name, h)
		}
		if r.Header.Get("X-Secret") != "s" {
			t.Errorf("%s: the original request was changed", name)
		}
	}
	for _, c := range []HeaderChanges{
		{Set: map[string]string{"X": "a\r\nB: c"}}, {Set: map[string]string{"bad name": "x"}},
		{Set: map[string]string{"": "x"}}, {Remove: []string{"content-length"}},
		{Set: map[string]string{"X-A": "1", "x-a": "2"}},
	} {
		if _, err := NewHeaders(HeadersConfig{Response: c}); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}
