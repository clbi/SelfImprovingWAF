// Package crs blocks known attacks with the OWASP Core Rule Set, run by the Coraza engine.
//
// Create one WAF per app and put its Middleware in front of the app's handler. The client address
// is taken from Request.RemoteAddr, so resolve trusted proxies before this middleware.
//
// Request bodies above the in-memory limit and uploaded files are inspected through temporary
// files, so the process needs a writable temporary directory (/tmp, or TMPDIR).
package crs

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/crs/ruleset"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	corazahttp "github.com/corazawaf/coraza/v3/http"
	"github.com/corazawaf/coraza/v3/types"
)

// WAF is the known-attack protection of one app. It is safe for concurrent use.
type WAF struct {
	cfg    Config
	engine coraza.WAF // nil when the mode is off
}

// New loads the rules, which takes a noticeable fraction of a second. To change the config, create
// a new WAF, switch to it and then close the old one.
func New(cfg Config) (*WAF, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("crs config: %w", err)
	}
	w := &WAF{cfg: cfg.withDefaults()}
	if w.cfg.Mode == ModeOff {
		return w, nil
	}
	engine, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithRootFS(ruleset.FS).
		WithDirectives(w.cfg.directives()).
		WithDirectivesFromFile("rules/*.conf"))
	if err != nil {
		return nil, fmt.Errorf("load the core rule set: %w", err)
	}
	w.engine = engine
	return w, nil
}

// Close frees the compiled rules. Requests in progress are not affected.
func (w *WAF) Close() error {
	if c, ok := w.engine.(experimental.WAFCloser); ok {
		return c.Close()
	}
	return nil
}

// Middleware inspects each request before next sees it.
func (w *WAF) Middleware(next http.Handler) http.Handler {
	if w.engine == nil {
		return next
	}
	inspected := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		insp := inspectionFrom(r.Context())
		insp.passed = true
		insp.requestMatches = matches(insp.tx)
		next.ServeHTTP(rw, r)
	})
	handler := corazahttp.WrapHandler(hookedWAF{w.engine}, inspected)

	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		insp := &inspection{
			cfg: &w.cfg,
			event: Event{
				Time:      time.Now(),
				ClientIP:  clientIP(r.RemoteAddr),
				Host:      r.Host,
				Method:    r.Method,
				Path:      r.URL.Path,
				UserAgent: r.UserAgent(),
			},
		}
		handler.ServeHTTP(rw, r.WithContext(context.WithValue(r.Context(), inspectionKey{}, insp)))
		if insp.event.Blocked && !insp.passed {
			// Only the status line has been sent so far.
			fmt.Fprintf(rw, "The request was blocked by the web application firewall.\nReference: %s\n", insp.event.ID)
		}
	})
}

// Matches returns the rules that the request matched without being blocked, for handlers behind
// the middleware. A request with matches should not be learned from as normal traffic.
func Matches(ctx context.Context) []Match {
	if insp := inspectionFrom(ctx); insp != nil {
		return insp.requestMatches
	}
	return nil
}

type inspectionKey struct{}

// inspection follows one request through the engine.
type inspection struct {
	cfg            *Config
	event          Event
	tx             types.Transaction
	passed         bool // the request reached the app
	requestMatches []Match
}

func inspectionFrom(ctx context.Context) *inspection {
	insp, _ := ctx.Value(inspectionKey{}).(*inspection)
	return insp
}

// finish must run before the transaction is closed, because the engine reuses it afterwards.
func (i *inspection) finish() {
	e := &i.event
	e.ID = i.tx.ID()
	e.Matches = matches(i.tx)
	e.InboundScore = inboundScore(i.tx)
	if it := i.tx.Interruption(); it != nil {
		e.Blocked = true
		e.Status = it.Status
		if e.Status == 0 {
			e.Status = http.StatusForbidden
		}
	}
	if d, ok := i.tx.(interface{ IsDetectionOnlyInterrupted() bool }); ok {
		e.WouldBlock = !e.Blocked && d.IsDetectionOnlyInterrupted()
	}
	i.tx = nil
	if i.cfg.OnEvent != nil && (e.Blocked || e.WouldBlock || len(e.Matches) > 0) {
		i.cfg.OnEvent(*e)
	}
}

// hookedWAF connects each engine transaction to the inspection in the request's context.
type hookedWAF struct{ coraza.WAF }

func (h hookedWAF) NewTransactionWithOptions(o experimental.Options) types.Transaction {
	var tx types.Transaction
	if w, ok := h.WAF.(experimental.WAFWithOptions); ok {
		tx = w.NewTransactionWithOptions(o)
	} else {
		tx = h.WAF.NewTransaction()
	}
	insp := inspectionFrom(o.Context)
	insp.tx = tx
	return hookedTransaction{tx, insp}
}

type hookedTransaction struct {
	types.Transaction
	insp *inspection
}

// ProcessLogging is the engine's last step for every request.
func (t hookedTransaction) ProcessLogging() {
	t.Transaction.ProcessLogging()
	t.insp.finish()
}

func matches(tx types.Transaction) []Match {
	var out []Match
	for _, m := range tx.MatchedRules() {
		rule := m.Rule()
		// Rules without a message are the rule set's own bookkeeping.
		if m.Message() == "" || !excludable(rule.ID()) {
			continue
		}
		match := Match{
			RuleID:   rule.ID(),
			Message:  m.Message(),
			Severity: rule.Severity().String(),
			Tags:     slices.Clone(rule.Tags()),
		}
		for _, d := range m.MatchedDatas() {
			field := d.Variable().Name()
			if d.Key() != "" {
				field += ":" + d.Key()
			}
			if !slices.Contains(match.Fields, field) {
				match.Fields = append(match.Fields, field)
			}
		}
		out = append(out, match)
	}
	return out
}

func inboundScore(tx types.Transaction) int {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return 0
	}
	v := state.Variables().TX().Get("blocking_inbound_anomaly_score")
	if len(v) == 0 {
		return 0
	}
	n, _ := strconv.Atoi(v[0])
	return n
}

func clientIP(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}
