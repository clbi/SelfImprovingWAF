package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCallAPI(t *testing.T) {
	token := strings.Repeat("t", 32)
	t.Setenv("WAF_TEST_API_TOKEN", token)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/missing" {
			w.WriteHeader(http.StatusNotFound)
		}
		body, _ := io.ReadAll(r.Body)
		io.WriteString(w, strings.Join([]string{r.Method, r.URL.String(), r.Header.Get("Content-Type"), r.Header.Get("If-Match"), string(body)}, "|"))
	}))
	defer api.Close()
	path := filepath.Join(t.TempDir(), "waf.yaml")
	settings := "admin: {listen: '" + api.Listener.Addr().String() + "', token: {env: WAF_TEST_API_TOKEN}}\n" +
		"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a']}\n"
	if err := os.WriteFile(path, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		args, want string
		fails      bool
	}{
		{"/v1/status?x=1", "GET|/v1/status?x=1|application/json||", false},
		{"-d {} /v1/x", "POST|/v1/x|application/json||{}", false},
		{"-X PUT -H If-Match:abc -d @- /v1/config", "PUT|/v1/config|application/yaml|abc|from stdin", false},
		{"/missing", "GET|/missing|application/json||", true},
		{"no-slash", "", true},
	} {
		var out bytes.Buffer
		err := callAPI(append([]string{"-config", path}, strings.Fields(tt.args)...), strings.NewReader("from stdin"), &out)
		if out.String() != tt.want || (err != nil) != tt.fails {
			t.Errorf("%s gave %q, %v; want %q", tt.args, &out, err, tt.want)
		}
	}
}

func TestLocalAddress(t *testing.T) {
	for in, want := range map[string]string{
		":9180":          "localhost:9180",
		"0.0.0.0:9180":   "localhost:9180",
		"[::]:9180":      "localhost:9180",
		"127.0.0.1:9180": "127.0.0.1:9180",
	} {
		if got := localAddress(in); got != want {
			t.Errorf("localAddress(%q) = %q, want %q", in, got, want)
		}
	}
}
