package appmap

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func read(t *testing.T, method, target, contentType, body string) *Request {
	t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	req := ReadRequest(r, 0)
	left, err := io.ReadAll(r.Body)
	if err != nil || string(left) != body {
		t.Fatalf("body was not restored: %q, %v", left, err)
	}
	return req
}

func inputs(in []Input) []string {
	var out []string
	for _, i := range in {
		out = append(out, fmt.Sprintf("%s %s=%s (%s)", i.Location, i.Name, i.Value, i.Kind))
	}
	return out
}

func wantInputs(t *testing.T, got []Input, want ...string) {
	t.Helper()
	if g := inputs(got); !slices.Equal(g, want) {
		t.Errorf("got  %q\nwant %q", g, want)
	}
}

func TestPathTemplates(t *testing.T) {
	for path, want := range map[string]string{
		"/":                  "/",
		"/users/42/":         "/users/{id}",
		"/users/42/orders/7": "/users/{id}/orders/{id}",
		"/o/3f2504e0-4f89-41d3-9a0c-0305e82c3301": "/o/{uuid}",
		"/reset/9f86d081884c7d659a2feaa0c55ad015": "/reset/{token}",
		"/u/anna@example.com":                     "/u/{email}",
		"/calendar/2026-12-23":                    "/calendar/{date}",
		"/assets/app.3f2a9c.js":                   "/assets/{file}.js",
		"/backup.zip":                             "/backup.zip",
		"/blogg/våra-nyheter-2026":                "/blogg/våra-nyheter-2026",
		"/InternationalizationSettings":           "/InternationalizationSettings",
		"/x/a%20b":                                "/x/{text}",
		"/x/%7Bid%7D":                             "/x/{text}",
		"/p/811218-9876":                          "/p/{text}",
	} {
		req := read(t, "GET", path, "", "")
		if got := joinTemplate(req.template); got != want {
			t.Errorf("%s: got %s, want %s", path, got, want)
		}
		if len(req.Problems) > 0 {
			t.Errorf("%s: unexpected %v", path, req.Problems)
		}
	}
}

func TestQueryAndCookies(t *testing.T) {
	r := httptest.NewRequest("HEAD", "/s?q=r%C3%B6d+cykel&page=2&page=3&flag", nil)
	r.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})
	req := ReadRequest(r, 0)
	if req.Method != "GET" {
		t.Errorf("HEAD should be read as GET, got %s", req.Method)
	}
	wantInputs(t, req.Inputs, "query q=röd cykel (text)", "query page=2 (integer)",
		"query page=3 (integer)", "query flag= (empty)", "cookie theme=dark (word)")
}

func TestJSONBody(t *testing.T) {
	req := read(t, "POST", "/orders", "application/json; charset=utf-8",
		`{"a":{"b":1},"a.b":"x","items":[{"n":1.5},{"n":null}],"tags":[],"by":{"anna@example.com":true},"d":1,"d":2}`)
	if len(req.Problems) > 0 {
		t.Fatal(req.Problems)
	}
	wantInputs(t, req.Inputs, "json a.b=1 (integer)", `json "a.b"=x (word)`,
		"json items[].n=1.5 (decimal)", "json items[].n= (null)", "json tags[]= (empty)",
		"json by.{email}=true (bool)", "json d=1 (integer)", "json d=2 (integer)")

	wantInputs(t, read(t, "POST", "/", "application/json", `[{"x":1}]`).Inputs, "json $[].x=1 (integer)")
	wantInputs(t, read(t, "POST", "/", "application/json", `"hi"`).Inputs, "json $=hi (word)")
}

func TestFormBodies(t *testing.T) {
	req := read(t, "POST", "/", "application/x-www-form-urlencoded", "a=1&b=hej+du")
	wantInputs(t, req.Inputs, "form a=1 (integer)", "form b=hej du (text)")

	body := "--B\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhej\r\n" +
		"--B\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"cv.pdf\"\r\n\r\n%PDF\r\n--B--\r\n"
	req = read(t, "POST", "/", "multipart/form-data; boundary=B", body)
	wantInputs(t, req.Inputs, "form title=hej (word)", "form doc= (file)")
	if req.Inputs[1].Length != 4 || len(req.Problems) > 0 {
		t.Errorf("got %+v", req)
	}
}

func TestProblems(t *testing.T) {
	const form, js = "application/x-www-form-urlencoded", "application/json"
	for _, c := range []struct {
		target, contentType, body string
		want                      Problem
	}{
		{"/a/%2e%2e/b", "", "", ProblemPath},
		{"/a//b", "", "", ProblemPath},
		{"/a%2Fb", "", "", ProblemPath},
		{"/a;x=1", "", "", ProblemPath},
		{"/?a=1;b=2", "", "", ProblemQuery},
		{"/?a=%zz", "", "", ProblemQuery},
		{"/", "", "x", ProblemBodyType},
		{"/", js + "; charset=utf-7", "{}", ProblemBodyEncoded},
		{"/", js, `{"a":1`, ProblemBodyMalformed},
		{"/", js, `{"a":1} {"b":2}`, ProblemBodyMalformed},
		{"/", js, strings.Repeat("[", 50) + strings.Repeat("]", 50), ProblemTooComplex},
		{"/", form, strings.Repeat("a=1&", 1001), ProblemTooComplex},
		{"/", form, strings.Repeat("a", DefaultMaxBody+1), ProblemBodyTooLarge},
		{"/", "multipart/form-data", "x", ProblemBodyMalformed},
	} {
		if req := read(t, "POST", c.target, c.contentType, c.body); !slices.Contains(req.Problems, c.want) {
			t.Errorf("%s %.40q: got %v, want %q", c.target, c.body, req.Problems, c.want)
		}
	}
	// Chunked bodies have no declared size.
	r := httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("a", 100)))
	r.ContentLength = -1
	r.Header.Set("Content-Type", form)
	if req := ReadRequest(r, 10); !slices.Contains(req.Problems, ProblemBodyTooLarge) {
		t.Errorf("got %v", req.Problems)
	}
	if left, _ := io.ReadAll(r.Body); len(left) != 100 {
		t.Errorf("%d bytes left, want 100", len(left))
	}
}

func TestEmptyBodyOfUnknownSize(t *testing.T) {
	r := httptest.NewRequest("POST", "/", strings.NewReader(""))
	r.ContentLength = -1
	if req := ReadRequest(r, 0); len(req.Problems) > 0 || req.BodySize != 0 {
		t.Errorf("got %+v", req)
	}
}

func TestOpaqueBody(t *testing.T) {
	req := read(t, "PUT", "/photo", "image/png", "\x89PNG")
	if !req.Opaque || len(req.Problems) > 0 || req.MediaType != "image/png" {
		t.Errorf("got %+v", req)
	}
}

func TestReadOnce(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	req := ReadRequest(r, 0)
	if ReadRequest(WithRequest(r, req), 0) != req {
		t.Error("want the attached view back")
	}
}

func TestMatcher(t *testing.T) {
	m := Map{Endpoints: []*Endpoint{
		{Method: "GET", Path: "/users/{id}"},
		{Method: "GET", Path: "/{name}"},
		{Method: "GET", Path: "/about"},
		{Method: "GET", Path: "/{name}/{name}"},
		{Method: "GET", Path: "/blog/{name}"},
	}}
	mt := m.Matcher()
	for path, want := range map[string]string{
		"/users/7": "/users/{id}", "/about": "/about", "/other": "/{name}", "/5": "/{name}",
		"/blog/hej": "/blog/{name}", "/x/y": "/{name}/{name}", "/a/b/c": "", "/": "", "/x.js": "",
	} {
		got := ""
		if e := mt.Match(read(t, "GET", path, "", "")); e != nil {
			got = e.Path
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", path, got, want)
		}
	}
	if mt.Match(read(t, "POST", "/about", "", "")) != nil {
		t.Error("the method must match")
	}
	wantInputs(t, read(t, "GET", "/users/7?x=1", "", "").InputsFor(m.Endpoints[0]),
		"path 2=7 (integer)", "query x=1 (integer)")
}
