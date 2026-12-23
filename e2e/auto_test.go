//go:build e2e

package e2e

import (
	"net/http"
	"testing"
	"time"
)

// TestAutoApproval lets rules activate themselves.
func TestAutoApproval(t *testing.T) {
	t.Parallel()
	protected := startApp(t)
	// The quiet time leaves room to turn proposals down.
	w := startWAF(t, protected.address, settings{
		App: accessRules + ", approval: auto, min_observed: 8s, shadow_quiet: 8s}",
	})

	for n := range sources {
		target.Visit(t, w.visitor(n+1), n)
	}
	// No misuse is tried until the rules are active, because a rule does not
	// activate itself while a stored request speaks against it.
	step(t, "a person can still turn proposals down", func(t *testing.T) {
		eventually(t, 5*time.Second, func() error {
			_, err := w.rule(target.Misuses[0], "proposed")
			return err
		})
		proposed, err := w.rules("proposed")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range proposed {
			if turnedDown(r) {
				if err := w.decide(r, "reject"); err != nil {
					t.Error(err)
				}
			}
		}
	})

	step(t, "learned rules activate themselves, but access rules do not", func(t *testing.T) {
		for n := range sources {
			target.Visit(t, w.visitor(n+1), n+sources)
		}
		time.Sleep(9 * time.Second)
		// Proposals are looked at once an hour, and when the WAF starts.
		w.restart(t, "TERM")
		eventually(t, 5*time.Second, func() error {
			for _, m := range target.Misuses {
				want := "active"
				if m.Kind == "access" {
					want = "proposed"
				}
				if _, err := w.rule(m, want); err != nil {
					return err
				}
			}
			return nil
		})
		tryAll(t, w, func(m misuse) int {
			if m.Kind == "access" {
				return m.Status
			}
			return http.StatusForbidden
		})
		for n := range sources {
			target.Visit(t, w.visitor(n+10), n+2*sources)
		}
	})
}
