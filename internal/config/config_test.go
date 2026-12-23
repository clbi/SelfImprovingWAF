package config

import (
	"strings"
	"testing"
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
	if got := cfg.Apps[0].Domains[0]; got != "shop.example.com" {
		t.Errorf("domain = %q, want it lowercased without the trailing dot", got)
	}
	if got := cfg.Apps[0].Upstreams[0].Host; got != "shop:3000" {
		t.Errorf("upstream host = %q", got)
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
		"upstream no host":  {"apps:\n" + app("a", "a.test", "shop:3000"), "must look like"},
		"upstream has path": {"apps:\n" + app("a", "a.test", "http://a/x"), "must look like"},
		"null upstream":     {"apps:\n  - {name: a, domains: [a.test], upstreams: [null]}", "exactly one upstream"},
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
