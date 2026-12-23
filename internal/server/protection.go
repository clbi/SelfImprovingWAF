package server

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/clbi/SelfImprovingWAF/internal/appmap"
	"github.com/clbi/SelfImprovingWAF/internal/config"
	"github.com/clbi/SelfImprovingWAF/internal/crs"
	"github.com/clbi/SelfImprovingWAF/internal/events"
	"github.com/clbi/SelfImprovingWAF/internal/rules"
)

// buildProtection puts the core rules in front of next.
func (rt *runtime) buildProtection(app config.App, log *slog.Logger, list *events.Log, next http.Handler) (http.Handler, error) {
	settings := app.Protection.CoreRules()
	settings.OnEvent = func(e crs.Event) {
		logAttack(log, e)
		list.Add(attackEvent(app.Name, e))
	}
	waf, err := crs.New(settings)
	if err != nil {
		return nil, err
	}
	rt.onDrained = append(rt.onDrained, waf.Close)
	return waf.Middleware(next), nil
}

// attackEvent describes what the core rules did.
func attackEvent(app string, e crs.Event) events.Event {
	out := events.Event{
		ID: e.ID, Time: e.Time, Type: events.RequestSuspected, App: app, Source: events.SourceCoreRules,
		ClientIP: e.ClientIP, Method: e.Method, VHost: e.Host, URI: appmap.MaskPath(e.Path), UserAgent: e.UserAgent,
		Score: e.InboundScore, WouldBlock: e.WouldBlock,
	}
	if e.Blocked {
		out.Type, out.Status = events.RequestBlocked, e.Status
	}
	var ids, fields []string
	for _, m := range e.Matches {
		ids = append(ids, strconv.Itoa(m.RuleID))
		fields = append(fields, m.Fields...)
	}
	out.RuleID, out.Fields = strings.Join(ids, ","), strings.Join(fields, ",")
	return out
}

// ruleEvent describes a request that a learned rule or an access rule stopped.
func ruleEvent(b rules.Block) events.Event {
	out := events.Event{
		ID: b.ID, Time: b.Time, Type: events.RequestBlocked, App: b.App, Source: events.SourceLearnedRule,
		ClientIP: b.Client, Method: b.Method, VHost: b.Host, URI: appmap.MaskPath(b.Path), UserAgent: b.UserAgent,
		Status: b.Status, RuleID: b.Rule,
	}
	if b.Kind == rules.KindAccess {
		out.Source = events.SourceAccessRule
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
