package server

import (
	"log/slog"
	"net/http"

	"github.com/clbi/SelfImprovingWAF/internal/config"
	"github.com/clbi/SelfImprovingWAF/internal/crs"
)

// buildProtection puts the core rules in front of next.
func (rt *runtime) buildProtection(app config.App, log *slog.Logger, next http.Handler) (http.Handler, error) {
	settings := app.Protection.CoreRules()
	settings.OnEvent = func(e crs.Event) { logAttack(log, e) }
	waf, err := crs.New(settings)
	if err != nil {
		return nil, err
	}
	rt.onDrained = append(rt.onDrained, waf.Close)
	return waf.Middleware(next), nil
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
	log.Warn(msg, "event", e.ID, "client", e.ClientIP, "method", e.Method, "path", e.Path,
		"score", e.InboundScore, "would_block", e.WouldBlock, "core_rules", ids, "fields", fields)
}

// looksLikeAttack keeps requests that the core rules reacted to, but let
// through, from being learned as normal.
func looksLikeAttack(r *http.Request) bool { return len(crs.Matches(r.Context())) > 0 }
