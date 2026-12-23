package server

import (
	"net/http"

	"github.com/clbi/SelfImprovingWAF/internal/appmap"
	"github.com/clbi/SelfImprovingWAF/internal/config"
	"github.com/clbi/SelfImprovingWAF/internal/events"
	"github.com/clbi/SelfImprovingWAF/internal/proxy"
)

// observer returns what adds requests to list, if cfg asks for that. Placed
// outside the router and the limits, it also sees requests that reach no app.
func observer(cfg *config.Config, list *events.Log) func(http.Handler) http.Handler {
	if !cfg.Syslog.LogsAccess(0) {
		return func(next http.Handler) http.Handler { return next }
	}
	byDomain := map[string]string{}
	for _, app := range cfg.Apps {
		for _, d := range app.Domains {
			byDomain[d] = app.Name
		}
	}
	apps := proxy.NewDomains(byDomain)
	return func(next http.Handler) http.Handler {
		return proxy.Observe(func(a proxy.Access) {
			if !cfg.Syslog.LogsAccess(a.Status) {
				return
			}
			app, _ := apps.Find(a.Host)
			list.Add(events.Event{
				Type: events.Request, App: app, ClientIP: a.Client, Method: a.Method, VHost: a.Host,
				URI: appmap.MaskPath(a.Path), Status: a.Status, UserAgent: a.UserAgent,
			})
		}, next)
	}
}
