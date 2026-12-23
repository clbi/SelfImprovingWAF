package server

import (
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/appmap"
	"github.com/clbi/SelfImprovingWAF/internal/config"
	"github.com/clbi/SelfImprovingWAF/internal/events"
	"github.com/clbi/SelfImprovingWAF/internal/rules"
)

// buildLearning opens the map of each app, and the rules made from them.
func (rt *runtime) buildLearning(cfg *config.Config, svc *services) error {
	for _, app := range cfg.Apps {
		settings := app.MapConfig()
		settings.Dir = filepath.Join(svc.dataDir, "maps", app.Name)
		settings.Log = rt.log.With("app", app.Name)
		settings.Suspicious = looksLikeAttack
		learner, err := appmap.Open(settings)
		if err != nil {
			return err
		}
		rt.apps[app.Name] = app
		rt.maps[app.Name] = learner
		rt.onRetired = append(rt.onRetired, learner.Close)
	}
	source := ruleSource{rt.maps}
	settings := cfg.RulesConfig()
	settings.OnChange = func(app, id string, h rules.Entry) {
		svc.events.Add(events.Event{Type: events.RuleChanged, Time: h.Time, App: app, RuleID: id, Action: h.Action, By: h.By, Client: h.Client, Actor: h.Actor, Message: h.Explanation})
	}
	settings.OnBlock = func(b rules.Block) { svc.events.Add(ruleEvent(b)) }
	engine, err := rules.New(svc.rules, settings,
		rules.Sources{Parser: source, Map: source, Examples: source, Findings: source}, rt.log)
	if err != nil {
		return err
	}
	rt.rules = engine
	rt.onRetired = append(rt.onRetired, engine.Close)
	return nil
}

// readOnce attaches the parsed view of the request, so that the rules and the
// map share it instead of parsing twice.
func readOnce(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := appmap.ReadRequest(r, 0)
		next.ServeHTTP(w, appmap.WithRequest(r, req))
	})
}

// appUpdated pauses the rules for what changed in an app, and starts learning
// it again.
func (rt *runtime) appUpdated(app string, source rules.UpdateSource, changes []rules.AppChange) error {
	learner := rt.maps[app]
	if learner == nil || len(changes) == 0 {
		return nil // the app was removed, or nothing is known to have changed
	}
	// Learning must start after the update, or the rules would wait for ever.
	now := time.Now()
	err := rt.rules.AppUpdated(rules.Update{App: app, Source: source, Time: now, Changes: changes})
	if err != nil {
		return err
	}
	if paths := relearnPaths(learner.Snapshot(), changes); len(paths) > 0 {
		learner.Relearn(paths...)
	}
	return nil
}

// relearnPaths gives the addresses to learn again, for the same changes that
// make the rule engine pause rules.
func relearnPaths(m *appmap.Map, changes []rules.AppChange) []string {
	var paths []string
	add := func(path string) {
		paths = append(paths, path)
		// Rules can name placeholders in another way than the map.
		for _, e := range m.Endpoints {
			if shape(e.Path) == shape(path) {
				paths = append(paths, e.Path)
			}
		}
	}
	for _, c := range changes {
		if len(c.Parts) == 0 {
			add(c.Path)
		}
		for _, part := range c.Parts {
			switch {
			case part == rules.PartAssets, part == rules.PartSoftware:
				// These change on every page in every release.
			case part == rules.PartForms && len(c.Forms) > 0:
				for _, f := range c.Forms {
					add(f.Path)
				}
			default:
				add(c.Path)
			}
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

// shape is a path template without the names of its placeholders.
func shape(template string) string {
	segs := strings.Split(template, "/")
	for i, s := range segs {
		if _, suffix, ok := cutPlaceholder(s); ok {
			segs[i] = "{}" + suffix
		}
	}
	return strings.Join(segs, "/")
}

// cutPlaceholder splits a placeholder such as {id} or {file}.js into its name
// and what comes after it.
func cutPlaceholder(seg string) (name, suffix string, ok bool) {
	if !strings.HasPrefix(seg, "{") {
		return "", "", false
	}
	return strings.Cut(seg[1:], "}")
}
