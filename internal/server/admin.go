package server

import (
	"github.com/clbi/SelfImprovingWAF/internal/adminapi"
	"github.com/clbi/SelfImprovingWAF/internal/config"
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
	if cfg.Admin.TLS != nil {
		if rt.adminCert, err = cfg.Admin.TLS.Certificate(); err != nil {
			return err
		}
	}
	var apps appList
	for _, app := range cfg.Apps {
		apps = append(apps, adminapi.App{Name: app.Name, Domains: app.Domains, ApprovalMode: string(app.Rules.Mode())})
	}
	api, err := adminapi.New(settings, adminapi.Deps{
		Version:        s.version,
		Started:        s.started,
		Apps:           apps,
		Map:            adminMaps{rt},
		Examples:       adminMaps{rt},
		Rules:          adminRules{rt},
		Scanner:        adminScanner{rt, s.services.scanner},
		Notifications:  adminRules{rt},
		Deploys:        adminScanner{rt, s.services.scanner},
		Events:         s.services.events,
		Blocks:         s.services.blocks,
		TrustedProxies: cfg.TrustedNetworks(),
		Config:         s.file,
	}, rt.log)
	if err != nil {
		return err
	}
	rt.admin = api
	return nil
}

type appList []adminapi.App

func (a appList) Apps() []adminapi.App { return a }
