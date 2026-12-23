//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// configuration has shorter times than normal, so that the test does not have
// to wait for days.
const configuration = `
listen: {http: "LISTEN"}
admin: {listen: "ADMIN"}
log: {level: debug}
apps:
  - name: app
    domains: [DOMAIN]
    upstreams: ["http://UPSTREAM"]
    scan: {check_interval: 2s, request_interval: 5ms}
`

const sources = 6

// TestWAF follows one app from the day it is put behind the WAF until it has
// been updated. The steps build on each other.
func TestWAF(t *testing.T) {
	protected := startApp(t)
	w := startWAF(t, protected.address)

	step(t, "visitors can use the app", func(t *testing.T) {
		for n := range sources {
			target.Visit(t, w.visitor(n+1), n)
		}
	})

	step(t, "known attacks are stopped", func(t *testing.T) {
		for _, a := range target.Attacks {
			attacker := w.visitor(100)
			if status, _ := attacker.do(t, a.Method, a.Path, a.ContentType, []byte(a.Body)); status != http.StatusForbidden {
				t.Errorf("%s: got status %d, want 403", a.Name, status)
			}
			// Show that the attack is real, by going around the WAF.
			attacker.client = http.DefaultClient
			attacker.base = "http://" + protected.address
			status, answer := attacker.do(t, a.Method, a.Path, a.ContentType, []byte(a.Body))
			if status != a.Status || !strings.Contains(string(answer), a.Reveals) {
				t.Errorf("%s: does not work without the WAF either: %d %.300s", a.Name, status, answer)
			}
		}
	})

	step(t, "the scanner finds pages nobody has visited", func(t *testing.T) {
		eventually(t, time.Minute, func() error {
			found := map[string]bool{}
			for _, f := range w.logged(t, "scan finding") {
				found[f.text("path")] = true
			}
			for _, path := range target.Found {
				if !found[path] {
					return fmt.Errorf("%s was not found, only %v", path, found)
				}
			}
			return nil
		})
		if updates := w.logged(t, "the app was updated"); len(updates) > 0 {
			t.Errorf("an update was reported before there was one: %v", updates)
		}
	})

	step(t, "an update of the app is detected", func(t *testing.T) {
		protected.update(t)
		eventually(t, time.Minute, func() error {
			for _, u := range w.logged(t, "the app was updated") {
				if u.number("changes") > 0 {
					return nil
				}
			}
			return fmt.Errorf("no update has been reported")
		})
		target.Visit(t, w.visitor(1), 1)
	})
}

// step runs a part of the test, and ends the test if it fails.
func step(t *testing.T, name string, f func(*testing.T)) {
	t.Helper()
	if !t.Run(name, f) {
		t.FailNow()
	}
}
