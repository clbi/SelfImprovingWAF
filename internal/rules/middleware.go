package rules

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
)

// ruleSet is the rules of one app, prepared for use on requests. It is not
// changed once it is published.
type ruleSet struct {
	access   []*item
	enforced index
	trials   index
}

// item is one condition that requests are tested against.
type item struct {
	id      string
	kind    Kind
	state   State
	version int
	app     bool // about the whole app, and not one path
	pending bool // this is a pending change, not the rule itself
	matcher *matcher
	blocked *atomic.Int64
	trial   *counter
}

// index finds the items that can apply to a path by its number of segments.
type index struct {
	any      []*item
	byLength map[int][]*item
}

func (x *index) add(it *item) {
	if it.kind == KindAccess || it.app {
		x.any = append(x.any, it)
		return
	}
	if x.byLength == nil {
		x.byLength = make(map[int][]*item)
	}
	n := len(it.matcher.path)
	x.byLength[n] = append(x.byLength[n], it)
}

func (x *index) lookup(path []Value) iter.Seq[*item] {
	return func(yield func(*item) bool) {
		for _, it := range x.any {
			if !yield(it) {
				return
			}
		}
		for _, it := range x.byLength[len(path)] {
			if !yield(it) {
				return
			}
		}
	}
}

// each calls fn with every item that applies to the request, until it returns
// false. When none is about the path as it is written, the request is read as a
// forgiving server would, so that /API//users is no way around the rules for
// /api/users.
func (x *index) each(req *Request, fn func(*item, Verdict, error) bool) {
	known := false
	for it := range x.lookup(req.Path) {
		verdict, err := evaluate(it, req)
		if verdict == NotApplicable && err == nil {
			continue
		}
		known = known || !it.app
		if !fn(it, verdict, err) {
			return
		}
	}
	if known {
		return
	}
	req = req.loose()
	for it := range x.lookup(req.Path) {
		if it.app {
			continue // has had its say
		}
		verdict, err := evaluate(it, req)
		if verdict == NotApplicable && err == nil {
			continue
		}
		if !fn(it, verdict, err) {
			return
		}
	}
}

func (s *ruleSet) add(e *entry) {
	base := item{id: e.ID, kind: e.Kind, state: e.State, version: e.Version, blocked: e.blocked,
		app: e.Kind != KindAccess && e.Endpoint.Path == ""}
	if e.State == StateActive || e.State == StateProposed || e.State == StatePaused {
		it := base
		it.matcher = newMatcher(e.Kind, e.Endpoint, e.field(), e.Condition)
		switch {
		case e.State != StateActive:
			it.trial = e.trial
			s.trials.add(&it)
		case e.Kind == KindAccess:
			s.access = append(s.access, &it)
		default:
			s.enforced.add(&it)
		}
	}
	if e.Pending != nil && !e.Pending.Remove {
		it := base
		it.pending = true
		it.matcher = newMatcher(e.Kind, e.Endpoint, e.field(), e.Pending.Condition)
		it.trial = e.change
		s.trials.add(&it)
	}
}

func (s *ruleSet) empty() bool {
	return len(s.access) == 0 && len(s.enforced.any) == 0 && len(s.enforced.byLength) == 0 &&
		len(s.trials.any) == 0 && len(s.trials.byLength) == 0
}

// Middleware enforces the rules of an app in front of next. It belongs after
// the core rules. The client's address is taken from RemoteAddr.
func (e *Engine) Middleware(app string, next http.Handler) (http.Handler, error) {
	if _, err := e.Mode(app); err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// One set is used for the whole request, whatever changes meanwhile.
		set := (*e.store.sets.Load())[app]
		if set == nil || set.empty() || e.check(app, set, w, r) {
			next.ServeHTTP(w, r)
		}
	}), nil
}

// check reports whether the request may continue. If not, it has answered.
func (e *Engine) check(app string, set *ruleSet, w http.ResponseWriter, r *http.Request) bool {
	req, err := e.parse(app, r)
	if err == nil && req.Ambiguous && len(set.access) > 0 {
		err = errAmbiguous
	}
	if err != nil {
		// Without a path there is no telling whether an access rule applies.
		if len(set.access) > 0 {
			e.block(app, w, r, nil, err)
			return false
		}
		e.log.Error("request not checked against learned rules", "app", app, "error", err)
		return true
	}

	for _, it := range set.access {
		verdict, err := evaluate(it, &req)
		if err != nil || verdict == Violates || verdict == Undetermined {
			e.block(app, w, r, it, err)
			return false
		}
	}
	allowed := true
	set.enforced.each(&req, func(it *item, verdict Verdict, err error) bool {
		if err != nil {
			e.log.Error("learned rule failed", "app", app, "rule", it.id, "error", err)
			return true
		}
		// A request that cannot be read, for example because it is too large,
		// must not be a way around the rule. The trial has shown whether normal
		// requests are like that.
		if verdict == Undetermined {
			err = errUnreadable
		}
		if verdict != Allowed {
			e.block(app, w, r, it, err)
			allowed = false
		}
		return allowed
	})
	if !allowed {
		return false
	}

	now := e.store.now()
	set.trials.each(&req, func(it *item, verdict Verdict, err error) bool {
		if err != nil {
			e.log.Error("rule on trial failed", "app", app, "rule", it.id, "error", err)
			// Not knowing must not count in the rule's favour.
			verdict = Undetermined
		}
		it.trial.count(verdict, now, req.Client)
		if verdict == Violates {
			e.log.Info("rule would have blocked", "app", app, "rule", it.id, "kind", string(it.kind),
				"state", string(it.state), "pending_change", it.pending, "version", it.version)
		}
		return true
	})
	return true
}

var (
	errAmbiguous  = errors.New("the path can be read in several ways")
	errUnreadable = errors.New("not all of the request could be read")
)

func (e *Engine) parse(app string, r *http.Request) (req Request, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("parser panicked: %v", p)
		}
	}()
	req, err = e.src.Parser.Parse(app, r)
	// An address that cannot be read stays invalid, which access rules block.
	addr, _ := netip.ParseAddrPort(r.RemoteAddr)
	req.Client = addr.Addr()
	return req, err
}

func evaluate(it *item, req *Request) (v Verdict, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("evaluation panicked: %v", p)
		}
	}()
	return it.matcher.evaluate(req), nil
}

// block answers the request without saying why. The log connects the event ID
// to the rule, and leaves out values from the request.
func (e *Engine) block(app string, w http.ResponseWriter, r *http.Request, it *item, cause error) {
	event := rand.Text()
	args := []any{"app", app, "event", event, "client", r.RemoteAddr}
	if it != nil {
		it.blocked.Add(1)
		args = append(args, "rule", it.id, "kind", string(it.kind), "version", it.version)
	}
	if cause != nil {
		args = append(args, "error", cause)
	}
	e.log.Warn("request blocked", args...)
	if e.cfg.OnBlock != nil {
		b := Block{ID: event, Time: e.store.now(), App: app, Client: r.RemoteAddr, Method: r.Method, Path: r.URL.Path, Kind: KindAccess,
			Host: r.Host, UserAgent: r.UserAgent(), Status: http.StatusForbidden}
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			b.Client = host
		}
		if it != nil {
			b.Rule, b.Kind = it.id, it.kind
		}
		e.cfg.OnBlock(b)
	}

	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusForbidden)
	io.WriteString(w, "This request was blocked. Event ID: "+event+"\n")
}
