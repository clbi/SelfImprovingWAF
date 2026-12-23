package server

import (
	"context"
	"log/slog"
	"net/url"
	"path/filepath"

	"github.com/clbi/SelfImprovingWAF/internal/config"
	"github.com/clbi/SelfImprovingWAF/internal/scanner"
)

// services are the parts that live on when the configuration is reloaded,
// because they remember things or work in the background.
type services struct {
	dataDir string
	log     *slog.Logger
	scanner *scanner.Manager
}

func newServices(dataDir string, log *slog.Logger) *services {
	return &services{
		dataDir: dataDir,
		log:     log,
		scanner: scanner.NewManager(scanLog{log}, scanner.FileStore{Dir: filepath.Join(dataDir, "scanner")}, log),
	}
}

// apply hands a new configuration to the services. If it fails, they carry on
// with the previous one.
func (s *services) apply(cfg *config.Config) error {
	var targets []scanner.Target
	for _, app := range cfg.Apps {
		target, ok := app.ScanTarget()
		if !ok {
			continue
		}
		// The scanner only uses the host of the address, so it would look at
		// something else than the app that visitors see.
		if u, err := url.Parse(target.URL); err == nil && u.Path != "" && u.Path != "/" {
			s.log.Warn("the app is not scanned, because its upstream has a path", "app", app.Name)
			continue
		}
		targets = append(targets, target)
	}
	return s.scanner.SetTargets(targets)
}

func (s *services) close() { s.scanner.Close() }

// scanLog logs what the scanner learns, until the map can record it.
type scanLog struct{ log *slog.Logger }

func (l scanLog) RecordFinding(_ context.Context, f scanner.Finding) error {
	level := slog.LevelDebug
	if f.Kind == scanner.KindExposed {
		level = slog.LevelWarn
	}
	l.log.Log(context.Background(), level, "scan finding",
		"app", f.App, "kind", f.Kind, "method", f.Method, "path", f.Path, "status", f.Status)
	return nil
}

func (l scanLog) RecordUpdate(_ context.Context, u scanner.Update) error {
	l.log.Info("the app was updated", "app", u.App, "trigger", u.Trigger, "changes", len(u.Changes))
	return nil
}
