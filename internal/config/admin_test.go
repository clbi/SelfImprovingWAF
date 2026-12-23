package config

import (
	"strings"
	"testing"

	"github.com/clbi/SelfImprovingWAF/internal/adminapi"
)

func TestAdminClients(t *testing.T) {
	const apps = "\napps:\n  - {name: a, domains: [a.test], upstreams: ['http://a']}\n"
	for _, tt := range []struct{ admin, problem string }{
		{"{listen: ':9180', clients: [{name: soc, token: {env: X}, access: operate}]}", ""},
		{"{listen: ':9180'}", "admin.token"},
		{"{clients: [{name: soc, token: {env: X}, access: root}]}", "admin.clients[0].access"},
		{"{clients: [{name: soc}]}", "admin.clients[0].token"},
		{"{clients: [{name: soc, token: written-directly}]}", "a secret must be written as"},
		{"{clients: [{name: 'So C', token: {env: X}}]}", "admin.clients[0].name"},
		{"{clients: [{name: owner, token: {env: X}}]}", "already taken"},
		{"{clients: [{name: a, token: {env: X}}, {name: a, token: {env: Y}}]}", "already taken"},
		{"{tls: {cert: /cert.pem}}", "admin.tls"},
	} {
		_, err := Parse([]byte("admin: " + tt.admin + apps))
		if tt.problem == "" && err != nil || tt.problem != "" && (err == nil || !strings.Contains(err.Error(), tt.problem)) {
			t.Errorf("%s gave %v, want %q", tt.admin, err, tt.problem)
		}
	}

	cfg, err := Parse([]byte("admin: {clients: [{name: soc, token: {env: X}}]}" + apps))
	if err != nil || cfg.Admin.Clients[0].Access != adminapi.AccessRead {
		t.Errorf("a client without a level did not get read access: %+v, %v", cfg, err)
	}
}
