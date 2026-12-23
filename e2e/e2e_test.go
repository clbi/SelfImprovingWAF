//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

const sources = 6

// enough is how many visits it takes for learned ranges to stop growing, which
// they must do before they become rules.
const enough = 3 * sources

// accessRules begins the settings for rules. Visitors come from 127.0.1.0/24,
// which access rules must not let in.
const accessRules = "rules: {access_networks: [127.0.0.0/24], min_sources: 3"

// TestWAF follows one app from the day it is put behind the WAF until it has
// been updated. The steps build on each other.
func TestWAF(t *testing.T) {
	t.Parallel()
	protected := startApp(t)
	w := startWAF(t, protected.address, settings{App: accessRules + ", relearn_period: 5s}"})

	step(t, "visitors can use the app", func(t *testing.T) {
		for n := range enough {
			target.Visit(t, w.visitor(n%sources+1), n)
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
			var findings struct{ Items []object }
			if _, err := w.call(http.MethodGet, "/v1/apps/app/findings?limit=1000", nil, &findings); err != nil {
				return err
			}
			found := map[string]bool{}
			for _, f := range findings.Items {
				found[strings.TrimPrefix(f.text("endpoint"), "GET ")] = true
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

	step(t, "rules are proposed, but block nothing", func(t *testing.T) {
		eventually(t, 30*time.Second, func() error {
			for _, m := range target.Misuses {
				if _, err := w.rule(m, "proposed"); err != nil {
					return err
				}
			}
			return nil
		})
		tryAll(t, w, func(m misuse) int { return m.Status })
	})

	step(t, "approved rules stop misuse but not visitors", func(t *testing.T) {
		// More visitors, whom the proposals are tried on.
		for n := range sources {
			target.Visit(t, w.visitor(n+1), n+sources)
		}
		proposed, err := w.rules("proposed")
		if err != nil {
			t.Fatal(err)
		}
		var approve []object
		for _, r := range proposed {
			if turnedDown(r) {
				continue
			}
			t.Logf("approving %s %s: %s", r.text("kind"), r.text("endpoint"), r.text("explanation"))
			approve = append(approve, object{"id": r["id"], "version": r["version"]})
		}
		var approved struct{ Items []object }
		if _, err := w.call(http.MethodPost, "/v1/apps/app/rules/approve", object{"rules": approve}, &approved); err != nil {
			t.Fatal(err)
		}
		for _, item := range approved.Items {
			if item["error"] != nil {
				t.Errorf("rule %s was not approved: %v", item.text("id"), item["error"])
			}
		}
		tryAll(t, w, func(misuse) int { return http.StatusForbidden })
		for n := range sources {
			target.Visit(t, w.visitor(n+10), n+2*sources)
		}
	})

	step(t, "a restart forgets nothing", func(t *testing.T) {
		before, err := w.learned()
		if err != nil {
			t.Fatal(err)
		}
		w.restart(t, "TERM")
		after, err := w.learned()
		if err != nil {
			t.Fatal(err)
		}
		for endpoint, requests := range before {
			if after[endpoint] < requests {
				t.Errorf("%s had %d requests before the restart and %d after", endpoint, requests, after[endpoint])
			}
		}
		tryAll(t, w, func(misuse) int { return http.StatusForbidden })
		target.Visit(t, w.visitor(10), 4*sources)

		// Decisions must also survive when there is no time to save.
		w.restart(t, "KILL")
		tryAll(t, w, func(misuse) int { return http.StatusForbidden })
	})

	step(t, "secrets are not stored", func(t *testing.T) {
		w.restart(t, "TERM") // saves the map
		stored := docker(t, "cp", w.id+":/data", "-")
		if !strings.Contains(stored, "/rest/products/search") {
			t.Fatal("the map was not found in the stored data")
		}
		for _, secret := range target.Secrets {
			if strings.Contains(stored, secret) {
				t.Errorf("the stored data contains %q", secret)
			}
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

	// The visitors' sign-ups are what the paused rule is relearned from.
	changed := target.Misuses[0]
	step(t, "a deploy signal pauses the rules for what changed", func(t *testing.T) {
		signal := object{"endpoints": []string{changed.Endpoint}}
		if _, err := w.call(http.MethodPost, "/v1/apps/app/deployed", signal, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := w.rule(changed, "paused"); err != nil {
			t.Error(err)
		}
		tryAll(t, w, func(m misuse) int {
			if m.Endpoint == changed.Endpoint {
				return m.Status
			}
			return http.StatusForbidden
		})
		var notifications struct{ Items []object }
		if _, err := w.call(http.MethodGet, "/v1/notifications", nil, &notifications); err != nil {
			t.Error(err)
		}
		if len(notifications.Items) == 0 {
			t.Error("nobody was told that rules were paused")
		}
	})

	step(t, "paused rules come back when the app has been relearned", func(t *testing.T) {
		for n := range sources {
			target.Visit(t, w.visitor(n+20), n+3*sources)
		}
		eventually(t, 30*time.Second, func() error {
			_, err := w.rule(changed, "active")
			return err
		})
		tryAll(t, w, func(misuse) int { return http.StatusForbidden })
	})
}

// step runs a part of the test, and ends the test if it fails.
func step(t *testing.T, name string, f func(*testing.T)) {
	t.Helper()
	if !t.Run(name, f) {
		t.FailNow()
	}
}

// rules returns the app's rules in the given state.
func (w *waf) rules(state string) ([]object, error) {
	var list struct{ Items []object }
	_, err := w.call(http.MethodGet, "/v1/apps/app/rules?limit=1000&state="+state, nil, &list)
	return list.Items, err
}

// decide approves or rejects a rule.
func (w *waf) decide(rule object, decision string) error {
	path := "/v1/apps/app/rules/" + rule.text("id") + "/" + decision
	_, err := w.call(http.MethodPost, path, object{"version": rule["version"]}, nil)
	return err
}

// turnedDown reports whether a person would reject the proposal.
func turnedDown(rule object) bool {
	return rule.text("kind") == "limits" && slices.ContainsFunc(target.Reject, func(name string) bool {
		return strings.Contains(rule.text("explanation"), name)
	})
}

// learned returns how many requests each endpoint on the map has had.
func (w *waf) learned() (map[string]int, error) {
	var m struct{ Endpoints []object }
	if _, err := w.call(http.MethodGet, "/v1/apps/app/map", nil, &m); err != nil {
		return nil, err
	}
	requests := map[string]int{}
	for _, e := range m.Endpoints {
		requests[e.text("method")+" "+e.text("path")] = e.number("requests")
	}
	return requests, nil
}

// rule returns the rule that should stop m, if it is in the given state.
func (w *waf) rule(m misuse, state string) (object, error) {
	rules, err := w.rules(state)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		if r.text("kind") == m.Kind && r.text("endpoint") == m.Endpoint {
			return r, nil
		}
	}
	return nil, fmt.Errorf("no %s rule for %s is %s", m.Kind, m.Endpoint, state)
}

// tryAll tries every misuse and compares the answers with what want returns.
func tryAll(t *testing.T, w *waf, want func(misuse) int) {
	t.Helper()
	for i, m := range target.Misuses {
		if got := m.Try(t, w.visitor(50+i)); got != want(m) {
			t.Errorf("%s: got status %d, want %d", m.Name, got, want(m))
		}
	}
}
