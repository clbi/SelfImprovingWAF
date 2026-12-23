package config

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const valid = `
apps:
  - name: shop
    domains: [Shop.Example.com., "*.shop.example.com"]
    upstreams: ["http://shop:3000"]
`

func TestParseFillsInDefaults(t *testing.T) {
	cfg, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen.HTTP != ":80" || cfg.Log.Level != "info" || cfg.Log.Format != "json" {
		t.Errorf("unexpected defaults: %+v %+v", cfg.Listen, cfg.Log)
	}
	if cfg.Limits.PerVisitor != 512 {
		t.Errorf("visitor limit = %d, want the default", cfg.Limits.PerVisitor)
	}
	if got := cfg.Apps[0].Domains[0]; got != "shop.example.com" {
		t.Errorf("domain = %q, want it lowercased without the trailing dot", got)
	}
	if got := cfg.Apps[0].Upstreams[0].URL; got != "http://shop:3000" {
		t.Errorf("upstream = %q", got)
	}
}

func TestParseRejects(t *testing.T) {
	app := func(name, domain, upstream string) string {
		return "  - {name: " + name + ", domains: ['" + domain + "'], upstreams: ['" + upstream + "']}\n"
	}
	ok := app("a", "a.test", "http://a")
	tests := map[string]struct{ in, want string }{
		"empty file":        {"", "empty"},
		"unknown field":     {"lisen: {}\napps:\n" + ok, "lisen"},
		"two documents":     {valid + "---\n" + valid, "single YAML document"},
		"no apps":           {"log: {level: info}", "at least one app"},
		"duplicate name":    {"apps:\n" + ok + app("a", "b.test", "http://b"), "name is used more than once"},
		"duplicate domain":  {"apps:\n" + ok + app("b", "A.test", "http://b"), "used more than once"},
		"name with path":    {"apps:\n" + app("../x", "a.test", "http://a"), "lowercase letters"},
		"domain with port":  {"apps:\n" + app("a", "a.test:80", "http://a"), "not a valid domain"},
		"inner wildcard":    {"apps:\n" + app("a", "a.*.test", "http://a"), "not a valid domain"},
		"upstream no host":  {"apps:\n" + app("a", "a.test", "shop:3000"), "http or https URL"},
		"null upstream":     {"apps:\n  - {name: a, domains: [a.test], upstreams: [null]}", "either upstreams or static"},
		"plain upstream":    {"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a'], upstream_tls: {server_name: b}}", "starts with https://"},
		"missing authority": {"apps:\n  - {name: a, domains: [a.test], upstreams: ['https://a'], upstream_tls: {ca_file: /missing}}", "upstream_tls.ca_file"},
		"bad connect_from":  {"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a'], connect_from: [lan]}", "not an IP address"},
		"no handling":       {"apps:\n  - {name: a, domains: [a.test]}", "either upstreams or static"},
		"both kinds":        {"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a'], static: {root: /}}", "either upstreams or static"},
		"upstream field":    {"apps:\n  - {name: a, domains: [a.test], upstreams: [{url: 'http://a', wieght: 2}]}", "wieght"},
		"static no folder":  {"apps:\n  - {name: a, domains: [a.test], static: {root: /does/not/exist}}", "static files"},
		"unknown policy":    {"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a'], load_balancing: {policy: best}}", "best"},
		"static balancing":  {"apps:\n  - {name: a, domains: [a.test], static: {root: /}, load_balancing: {policy: random}}", "load_balancing"},
		"bad redirect":      {"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a'], redirects: [{from: old, to: /new}]}", "redirect"},
		"bad header":        {"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a'], headers: {response: {set: {'a b': c}}}}", "header"},
		"negative scan":     {"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a'], scan: {interval: -1s}}", "scan.interval"},
		"bad scan path":     {"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a'], scan: {exclude_paths: [admin]}}", "scan.exclude_paths"},
		"same addresses":    {"listen: {http: ':80', https: ':80'}\napps:\n" + ok, "different addresses"},
		"https wildcard":    {"apps:\n  - {name: a, domains: ['*.example.com'], upstreams: ['http://a'], https: true}", "cannot get a certificate"},
		"open admin api":    {"admin: {listen: ':9180'}\napps:\n" + ok, "token"},
		"plain token":       {"admin: {token: hunter2}\napps:\n" + ok, "{file: PATH}"},
		"admin address":     {"admin: {listen: ':80', token: {env: X}}\napps:\n" + ok, "admin.listen"},
		"bad protection":    {"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a'], protection: {mode: maybe}}", "protection"},
		"bad approval":      {"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a'], rules: {approval: never}}", "rules.approval"},
		"too many sources":  {"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a'], rules: {min_sources: 33}}", "rules.min_sources"},
		"learning sources":  {"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a'], learning: {min_sources: 33}}", "learning.min_sources"},
		"negative learning": {"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a'], learning: {retention: -1h}}", "learning"},
		"bad network":       {"apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a'], rules: {access_networks: [10.0.0.0]}}", "10.0.0.0"},
		"bad proxy":         {"trusted_proxies: [traefik]\napps:\n" + ok, "traefik"},
		"proxies everyone":  {"trusted_proxies: [0.0.0.0/0]\napps:\n" + ok, "trusts everyone"},
		"bad level":         {"log: {level: loud}\napps:\n" + ok, "log.level"},
		"bad address":       {"listen: {http: '80'}\napps:\n" + ok, "listen.http"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tt.in))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to mention %q", err, tt.want)
			}
		})
	}
}

func TestParseReadsTrustedProxies(t *testing.T) {
	cfg, err := Parse([]byte("trusted_proxies: [10.1.2.3/8, 192.0.2.7, 'fd00::1']\n" + valid))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(cfg.TrustedNetworks()); got != "[10.0.0.0/8 192.0.2.7/32 fd00::1/128]" {
		t.Errorf("trusted networks = %s", got)
	}
}

func TestParseReadsHandling(t *testing.T) {
	cfg, err := Parse([]byte(`
apps:
  - name: shop
    domains: [shop.test]
    upstreams:
      - http://one:3000
      - {url: "http://two:3000", weight: 3}
    load_balancing:
      policy: least_conn
      health_check: {path: /health, interval: 5s, expect_status: 204}
    compress: true
    redirects:
      - {from: /old/*, to: "/new/{rest}", status: 301}
    headers:
      response:
        remove: [Server]
        set: {X-Frame-Options: DENY}
`))
	if err != nil {
		t.Fatal(err)
	}
	app := cfg.Apps[0]
	pool, err := app.PoolConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(pool.Upstreams) != 2 || pool.Upstreams[0].URL != "http://one:3000" || pool.Upstreams[1].Weight != 3 {
		t.Errorf("upstreams = %+v", pool.Upstreams)
	}
	if h := pool.HealthCheck; pool.Policy != "least_conn" || h == nil || h.Path != "/health" || h.Interval != 5*time.Second || h.ExpectStatus != 204 {
		t.Errorf("load balancing = %+v, health check = %+v", pool, h)
	}
	if r := app.RedirectRules(); len(r) != 1 || r[0].Path != "/old/*" || r[0].Status != 301 {
		t.Errorf("redirects = %+v", r)
	}
	if h := app.HeadersConfig(); h.Response.Set["X-Frame-Options"] != "DENY" || len(h.Response.Remove) != 1 {
		t.Errorf("headers = %+v", h)
	}
	if !app.Compress {
		t.Error("compression is off")
	}
}

func TestScanIsOnlyForAppsThatCanBeScanned(t *testing.T) {
	for settings, want := range map[string]bool{
		"upstreams: ['http://a']":                         true,
		"upstreams: ['http://a'], scan: {enabled: true}":  true,
		"upstreams: ['http://a'], scan: {enabled: false}": false,
		"static: {root: /}":                               false,
	} {
		cfg, err := Parse([]byte("apps:\n  - {name: a, domains: ['*.a.test', a.test], " + settings + "}"))
		if err != nil {
			t.Fatal(err)
		}
		target, ok, err := cfg.Apps[0].ScanTarget()
		if err != nil {
			t.Fatal(err)
		}
		if ok != want {
			t.Errorf("%s: scanned = %v, want %v", settings, ok, want)
		}
		if ok && (target.URL != "http://a" || target.Host != "a.test") {
			t.Errorf("%s: target = %+v", settings, target)
		}
	}
}

func TestTheScannerSendsTheAppsRequestHeaders(t *testing.T) {
	cfg, err := Parse([]byte("apps:\n  - {name: a, domains: [a.test], upstreams: ['http://a'], headers: {request: {set: {x-from-waf: s}}}}"))
	if err != nil {
		t.Fatal(err)
	}
	target, _, err := cfg.Apps[0].ScanTarget()
	if err != nil || target.Header.Get("X-From-Waf") != "s" {
		t.Errorf("header = %v, error %v", target.Header, err)
	}
}

func TestHTTPSDomains(t *testing.T) {
	cfg, err := Parse([]byte(`
apps:
  - name: auto
    domains: [shop.example.com, "*.example.com", localhost, app.test, db.internal, my_app.example.com, 10.0.0.1, "::1", räksmörgås.example.com]
    upstreams: [http://a]
`))
	if err == nil {
		t.Fatal("a domain with non-ASCII letters was accepted", cfg)
	}
	cfg, err = Parse([]byte(`
apps:
  - name: auto
    domains: [shop.example.com, "*.example.com", localhost, app.test, db.internal, my_app.example.com, 10.0.0.1, "::1"]
    upstreams: [http://a]
  - name: off
    domains: [plain.example.com]
    upstreams: [http://a]
    https: false
`))
	if err != nil {
		t.Fatal(err)
	}
	if got, files := cfg.HTTPSDomains(); len(got) != 1 || got[0] != "shop.example.com" || len(files) != 0 {
		t.Errorf("HTTPSDomains() = %v, %v", got, files)
	}
}

func TestCertificatesFromAFolder(t *testing.T) {
	dir := t.TempDir()
	server := httptest.NewUnstartedServer(nil)
	server.StartTLS()
	defer server.Close()
	// The test certificate covers example.com, *.example.com and 127.0.0.1.
	cert := server.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{
		"a.key": {Type: "PRIVATE KEY", Bytes: key},
		"a.crt": {Type: "CERTIFICATE", Bytes: cert.Certificate[0]},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	settings := func(dir string) []byte {
		return fmt.Appendf(nil, `
tls: {certificate_dir: '%s'}
apps:
  - {name: a, domains: ["*.example.com"], upstreams: [http://a], https: true}
  - {name: b, domains: ["*.example.org", 127.0.0.1, example.com], upstreams: [http://a]}
`, dir)
	}
	cfg, err := Parse(settings(dir))
	if err != nil {
		t.Fatal(err)
	}
	automatic, files := cfg.HTTPSDomains()
	if !slices.Equal(automatic, []string{"example.com"}) || !slices.Equal(files, []string{"*.example.com"}) {
		t.Errorf("HTTPSDomains() = %v, %v", automatic, files)
	}
	if _, err := Parse(settings(t.TempDir())); err == nil || !strings.Contains(err.Error(), "certificate_dir") {
		t.Errorf("https without a certificate gave %v", err)
	}
	if _, err := Parse(settings(filepath.Join(dir, "missing"))); err == nil {
		t.Error("a missing folder was accepted")
	}
}
