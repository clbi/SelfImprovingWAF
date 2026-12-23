package config

import (
	"strings"
	"testing"
)

func TestSyslog(t *testing.T) {
	const apps = "\napps:\n  - {name: a, domains: [a.test], upstreams: ['http://a']}\n"
	for _, tt := range []struct{ syslog, problem string }{
		{"{address: 'soc.internal:6514', ca: /ca.pem, cert: /c.pem, key: /k.pem}", ""},
		{"{address: 'soc.internal:6514', access_log: errors}", ""},
		{"{address: 'soc.internal:6514', access_log: off}", ""},
		{"{address: 'soc.internal:6514', access_log: some}", "syslog.access_log"},
		{"{access_log: all}", "syslog.address"},
		{"{address: 'soc.internal'}", "syslog.address"},
		{"{address: ':6514'}", "syslog.address"},
		{"{ca: /ca.pem}", "syslog.address"},
		{"{address: 'soc.internal:6514', cert: /c.pem}", "cert and key"},
		{"{address: 'soc.internal:6514', app_name: 'my waf'}", "syslog.app_name"},
	} {
		cfg, err := Parse([]byte("syslog: " + tt.syslog + apps))
		if tt.problem == "" && err != nil || tt.problem != "" && (err == nil || !strings.Contains(err.Error(), tt.problem)) {
			t.Errorf("%s gave %v, want %q", tt.syslog, err, tt.problem)
		}
		if err == nil && cfg.Syslog.AppName != "waf" {
			t.Errorf("app name = %q", cfg.Syslog.AppName)
		}
	}
	cfg, err := Parse([]byte(strings.TrimSpace(apps)))
	if err != nil {
		t.Fatal(err)
	}
	if _, wanted := cfg.Syslog.SenderConfig(); wanted {
		t.Error("events are sent without an address")
	}
}
