//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"testing"
	"time"
)

// TestBehindProxy puts a trusted proxy between the visitors and the WAF. The
// proxy is played by requests from 127.0.1.200 that say who the visitor is.
func TestBehindProxy(t *testing.T) {
	t.Parallel()
	protected := startApp(t)
	w := startWAF(t, protected.address, settings{
		Global: "trusted_proxies: [127.0.1.200]",
		App:    accessRules + "}",
	})
	through := func(address string) *visitor {
		v := w.visitor(200)
		v.forwardedFor = address
		return v
	}

	step(t, "visitors who fake their address count as one", func(t *testing.T) {
		for n := range sources {
			v := w.visitor(1)
			v.forwardedFor = fmt.Sprintf("198.51.%d.1", n)
			target.Visit(t, v, n)
		}
		time.Sleep(time.Second) // several rounds of rule making
		if rule, err := w.rule(target.Misuses[0], "proposed"); err == nil {
			t.Errorf("a single visitor shaped a rule: %v", rule)
		}
	})

	step(t, "the WAF learns from visitors behind the proxy", func(t *testing.T) {
		for n := range enough {
			target.Visit(t, through(fmt.Sprintf("203.0.%d.1", n%sources)), n)
		}
		eventually(t, 10*time.Second, func() error {
			for _, m := range target.Misuses {
				if _, err := w.rule(m, "proposed"); err != nil {
					return err
				}
			}
			return nil
		})
	})

	step(t, "access rules look at the visitor and not at the proxy", func(t *testing.T) {
		for _, m := range target.Misuses {
			if m.Kind != "access" {
				continue
			}
			rule, err := w.rule(m, "proposed")
			if err != nil {
				t.Fatal(err)
			}
			if err := w.decide(rule, "approve"); err != nil {
				t.Fatal(err)
			}
			const allowed = "127.0.0.5"
			faker := w.visitor(1)
			faker.forwardedFor = allowed
			for _, tt := range []struct {
				who  string
				v    *visitor
				want int
			}{
				{"an allowed visitor behind the proxy", through(allowed), m.Status},
				{"another visitor behind the proxy", through("203.0.1.1"), http.StatusForbidden},
				{"a visitor who claims an allowed address to the proxy", through(allowed + ", 203.0.1.1"), http.StatusForbidden},
				{"a visitor who claims an allowed address without the proxy", faker, http.StatusForbidden},
			} {
				if got := m.Try(t, tt.v); got != tt.want {
					t.Errorf("%s: %s: got status %d, want %d", m.Name, tt.who, got, tt.want)
				}
			}
		}
	})
}
