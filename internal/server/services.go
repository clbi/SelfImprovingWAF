package server

import (
	"context"
	"log/slog"
	"path/filepath"
	"slices"

	"github.com/clbi/SelfImprovingWAF/internal/adminapi"
	"github.com/clbi/SelfImprovingWAF/internal/appmap"
	"github.com/clbi/SelfImprovingWAF/internal/blocklist"
	"github.com/clbi/SelfImprovingWAF/internal/config"
	"github.com/clbi/SelfImprovingWAF/internal/rules"
	"github.com/clbi/SelfImprovingWAF/internal/scanner"
)

// services are the parts that live on when the configuration is reloaded,
// because they remember things or work in the background.
type services struct {
	dataDir string
	log     *slog.Logger
	scanner *scanner.Manager
	rules   *rules.Store
	events  *adminapi.EventLog
	blocks  *blocklist.List
	limits  visitorLimits
}

// newServices starts the services. What the scanner finds goes to the runtime
// that current returns at the time.
func newServices(dataDir string, log *slog.Logger, current func() *runtime) (*services, error) {
	store, err := rules.OpenStore(filepath.Join(dataDir, "rules"))
	if err != nil {
		return nil, err
	}
	blocks, err := blocklist.Open(filepath.Join(dataDir, "blocks"))
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(dataDir, "scanner")
	forms, err := openForms(dir)
	if err != nil {
		return nil, err
	}
	sink := &scanSink{log: log, current: current, forms: forms}
	return &services{
		dataDir: dataDir,
		log:     log,
		rules:   store,
		events:  adminapi.NewEventLog(),
		blocks:  blocks,
		scanner: scanner.NewManager(sink, scanner.FileStore{Dir: dir}, log),
	}, nil
}

// apply hands a new configuration to the services.
func (s *services) apply(cfg *config.Config) {
	var targets []scanner.Target
	for _, app := range cfg.Apps {
		target, ok := app.ScanTarget()
		if !ok {
			continue
		}
		// The scanner only uses the host of the address, so it would look at
		// something else than the app that visitors see.
		if hasPath(target.URL) {
			s.log.Warn("the app is not scanned, because its upstream has a path", "app", app.Name)
			continue
		}
		targets = append(targets, target)
	}
	// The configuration has been validated, so this is not expected to fail.
	if err := s.scanner.SetTargets(targets); err != nil {
		s.log.Error("the scanner keeps its previous settings", "error", err)
	}
}

func (s *services) close() { s.scanner.Close() }

// scanSink passes on what the scanner learns to the map and the rules.
type scanSink struct {
	log     *slog.Logger
	current func() *runtime
	forms   *formStore
}

// RecordFinding implements scanner.Sink.
func (s *scanSink) RecordFinding(_ context.Context, f scanner.Finding) error {
	learner := s.current().maps[f.App]
	if learner == nil || !f.Visited {
		return nil
	}
	if err := s.forms.record(f); err != nil {
		return err
	}
	if f.Kind == scanner.KindExposed || f.Kind == scanner.KindListing {
		s.log.Warn("the scanner found something that should probably not be reachable", "kind", f.Kind,
			"app", f.App, "path", f.Path, "status", f.Status)
	}
	return learner.RecordFinding(appmap.Finding{
		Method: f.Method, Path: f.Path, Status: f.Status, ContentType: f.ContentType,
		FoundAt: f.Time, Label: findingLabel(f.Kind),
	})
}

// RecordUpdate implements scanner.Sink.
func (s *scanSink) RecordUpdate(_ context.Context, u scanner.Update) error {
	s.log.Info("the app was updated", "app", u.App, "trigger", u.Trigger, "changes", len(u.Changes))
	rt := s.current()
	learner := rt.maps[u.App]
	if learner == nil {
		return nil // the app was removed
	}
	changes := updateChanges(u.App, learner.Snapshot(), s.forms.targets, u.Changes)
	return rt.appUpdated(u.App, rules.UpdateFromScan, changes)
}

// updateChanges picks the changes that can come from an update of the app.
// Visitors decide what is on pages such as /users/{id}, and whether they exist.
// If those changes counted, a visitor could pause rules by removing a page of
// their own. The same goes for addresses that no visitors use. Only a changed
// form on such a page says something about the app.
func updateChanges(app string, m *appmap.Map, forms func(app, path string) []rules.Endpoint, found []scanner.Change) []rules.AppChange {
	var out []rules.AppChange
	for _, c := range found {
		if c.Kind == scanner.ChangeAdded {
			continue // nothing was learned about it before
		}
		change := rules.AppChange{Endpoint: rules.Endpoint{Path: c.Path}, Forms: forms(app, c.Path)}
		if m.FixedPage(c.Path) {
			for _, part := range c.Parts {
				change.Parts = append(change.Parts, string(part))
			}
		} else {
			if !slices.Contains(c.Parts, scanner.PartForms) || len(change.Forms) == 0 {
				continue
			}
			change.Parts = []string{rules.PartForms}
		}
		out = append(out, change)
	}
	return out
}
