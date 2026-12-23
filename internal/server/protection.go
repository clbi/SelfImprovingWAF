package server

import (
	"log/slog"
	"net/http"
	"strconv"

	"github.com/clbi/SelfImprovingWAF/internal/adminapi"
	"github.com/clbi/SelfImprovingWAF/internal/appmap"
	"github.com/clbi/SelfImprovingWAF/internal/config"
	"github.com/clbi/SelfImprovingWAF/internal/crs"
	"github.com/clbi/SelfImprovingWAF/internal/rules"
)

// buildProtection puts the core rules in front of next.
func (rt *runtime) buildProtection(app config.App, log *slog.Logger, events *adminapi.EventLog, next http.Handler) (http.Handler, error) {
	settings := app.Protection.CoreRules()
	settings.OnEvent = func(e crs.Event) {
		logAttack(log, e)
		events.Add(attackEvent(app.Name, e))
	}
	waf, err := crs.New(settings)
	if err != nil {
		return nil, err
	}
	rt.onDrained = append(rt.onDrained, waf.Close)
	return waf.Middleware(next), nil
}

// attackEvent describes what the core rules did for the admin API.
func attackEvent(app string, e crs.Event) adminapi.Event {
	out := adminapi.Event{
		ID: e.ID, Time: e.Time, App: app, Kind: adminapi.EventSuspected, Source: adminapi.SourceCoreRules,
		Client: e.ClientIP, Method: e.Method, Path: appmap.MaskPath(e.Path), Score: e.InboundScore, WouldBlock: e.WouldBlock,
	}
	if e.Blocked {
		out.Kind = adminapi.EventBlocked
	}
	for _, m := range e.Matches {
		out.Rules = append(out.Rules, strconv.Itoa(m.RuleID))
		out.Fields = append(out.Fields, m.Fields...)
	}
	return out
}

// ruleEvent describes a request that a learned rule or an access rule stopped.
func ruleEvent(b rules.Block) adminapi.Event {
	out := adminapi.Event{
		ID: b.ID, Time: b.Time, App: b.App, Kind: adminapi.EventBlocked, Source: adminapi.SourceLearnedRule,
		Client: b.Client, Method: b.Method, Path: appmap.MaskPath(b.Path),
	}
	if b.Kind == rules.KindAccess {
		out.Source = adminapi.SourceAccessRule
	}
	if b.Rule != "" {
		out.Rules = []string{b.Rule}
	}
	return out
}

// logAttack leaves out values from the request, since they can be sensitive.
func logAttack(log *slog.Logger, e crs.Event) {
	msg := "request matched core rules"
	if e.Blocked {
		msg = "request blocked"
	}
	var ids []int
	var fields []string
	for _, m := range e.Matches {
		ids = append(ids, m.RuleID)
		fields = append(fields, m.Fields...)
	}
	log.Warn(msg, "event", e.ID, "client", e.ClientIP, "method", e.Method, "path", appmap.MaskPath(e.Path),
		"score", e.InboundScore, "would_block", e.WouldBlock, "core_rules", ids, "fields", fields)
}

// looksLikeAttack keeps requests that the core rules reacted to, but let
// through, from being learned as normal.
func looksLikeAttack(r *http.Request) bool { return len(crs.Matches(r.Context())) > 0 }
