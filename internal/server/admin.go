package server

import (
	"context"
	"errors"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/adminapi"
	"github.com/clbi/SelfImprovingWAF/internal/config"
	"github.com/clbi/SelfImprovingWAF/internal/scanner"
)

// buildAdmin adds the admin API to rt, unless it is turned off.
func (s *Server) buildAdmin(cfg *config.Config, rt *runtime) error {
	if !cfg.Admin.IsEnabled() {
		return nil
	}
	settings, err := cfg.Admin.APIConfig()
	if err != nil {
		return err
	}
	var apps appList
	for _, app := range cfg.Apps {
		apps = append(apps, adminapi.App{Name: app.Name, Domains: app.Domains, ApprovalMode: "approve"})
	}
	api, err := adminapi.New(settings, adminapi.Deps{
		Version:       s.version,
		Started:       s.started,
		Apps:          apps,
		Map:           notConnected{},
		Examples:      notConnected{},
		Rules:         notConnected{},
		Scanner:       adminScanner{s.services.scanner},
		Notifications: notConnected{},
		Deploys:       s.services.scanner,
		Config:        s.file,
	}, rt.log)
	if err != nil {
		return err
	}
	rt.admin = api
	return nil
}

type appList []adminapi.App

func (a appList) Apps() []adminapi.App { return a }

// adminScanner lets the admin API start scans.
type adminScanner struct{ manager *scanner.Manager }

func (a adminScanner) StartScan(ctx context.Context, app string) error {
	err := a.manager.StartScan(ctx, app)
	if errors.Is(err, scanner.ErrScanRunning) {
		return adminapi.ErrScanRunning
	}
	return err
}

func (adminScanner) Findings(context.Context, string) ([]adminapi.Finding, error) {
	return nil, errNotConnected // the map will remember them
}

var errNotConnected = errors.New("this part is not connected to the WAF yet")

// notConnected stands in for the map and the rule engine. It answers with an
// error, since an empty list would say that there is nothing to see.
type notConnected struct{}

func (notConnected) Map(context.Context, string) (adminapi.AppMap, error) {
	return adminapi.AppMap{}, errNotConnected
}

func (notConnected) Changes(context.Context, string, time.Time) ([]adminapi.MapChange, error) {
	return nil, errNotConnected
}

func (notConnected) Examples(context.Context, string, string) ([]adminapi.Example, error) {
	return nil, errNotConnected
}

func (notConnected) DeleteExamples(context.Context, string, string) (int, error) {
	return 0, errNotConnected
}

func (notConnected) Rules(context.Context, string) ([]adminapi.Rule, error) {
	return nil, errNotConnected
}

func (notConnected) Replay(context.Context, string, string) (adminapi.ReplayReport, error) {
	return adminapi.ReplayReport{}, errNotConnected
}

func (notConnected) Approve(context.Context, string, string, int64) (adminapi.Rule, error) {
	return adminapi.Rule{}, errNotConnected
}

func (notConnected) Reject(context.Context, string, string, int64) (adminapi.Rule, error) {
	return adminapi.Rule{}, errNotConnected
}

func (notConnected) Retire(context.Context, string, string, int64) (adminapi.Rule, error) {
	return adminapi.Rule{}, errNotConnected
}

func (notConnected) EndpointsChanged(context.Context, string, []string) error {
	return errNotConnected
}

func (notConnected) Notifications(context.Context) ([]adminapi.Notification, error) {
	return nil, errNotConnected
}
