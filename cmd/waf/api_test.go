package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestCallAPIOverTLS(t *testing.T) {
	token := strings.Repeat("t", 32)
	t.Setenv("WAF_TEST_API_TOKEN", token)
	t.Setenv("WAF_TEST_READ_TOKEN", strings.Repeat("r", 32))
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer "+token {
			io.WriteString(w, "ok")
		}
	})
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	write := func() tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"waf.internal"}, NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
		os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	api := httptest.NewUnstartedServer(handler)
	api.TLS = &tls.Config{Certificates: []tls.Certificate{write()}}
	api.StartTLS()
	defer api.Close()

	path := filepath.Join(dir, "waf.yaml")
	settings := "admin:\n  listen: '" + api.Listener.Addr().String() + "'\n  tls: {cert: '" + certFile + "', key: '" + keyFile + "'}\n" +
		"  clients:\n    - {name: reader, token: {env: WAF_TEST_READ_TOKEN}}\n    - {name: boss, access: full, token: {env: WAF_TEST_API_TOKEN}}\n" +
		"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a']}\n"
	if err := os.WriteFile(path, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := callAPI([]string{"-config", path, "/v1/status"}, nil, &out); err != nil || out.String() != "ok" {
		t.Errorf("got %q, %v", &out, err)
	}
	// Another certificate than the configured one gets no token.
	write()
	if err := callAPI([]string{"-config", path, "/v1/status"}, nil, &out); err == nil {
		t.Error("an unknown certificate was trusted")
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
