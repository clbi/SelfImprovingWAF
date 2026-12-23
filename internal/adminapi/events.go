package adminapi

import (
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/events"
)

func (s *API) getEvents(w http.ResponseWriter, r *http.Request) error {
	q, err := parseQuery(r, "app", "limit", "cursor")
	if err != nil {
		return err
	}
	limit, err := pageLimit(q)
	if err != nil {
		return err
	}
	app := q.Get("app")
	if app != "" && !slices.ContainsFunc(s.deps.Apps.Apps(), func(a App) bool { return a.Name == app }) {
		return errorf(http.StatusNotFound, "unknown_app", "there is no app named %q", app)
	}
	page, err := s.deps.Events.Page(q.Get("cursor"), app, limit)
	if err != nil {
		return errorf(http.StatusBadRequest, "invalid_query", "%v", err)
	}
	writeJSON(w, http.StatusOK, page)
	return nil
}

const (
	loginFailedInterval = time.Minute
	maxLoginSources     = 1000
)

// failedLogins limits the events about failed logins to one per address and
// minute, so that guessing tokens cannot push out other events.
type failedLogins struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (f *failedLogins) report(address string, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if last, ok := f.last[address]; ok && now.Sub(last) < loginFailedInterval {
		return false
	}
	if f.last == nil {
		f.last = map[string]time.Time{}
	}
	for a, t := range f.last {
		if now.Sub(t) >= loginFailedInterval {
			delete(f.last, a)
		}
	}
	if len(f.last) >= maxLoginSources {
		return false
	}
	f.last[address] = now
	return true
}

func (s *API) loginFailed(r *http.Request) {
	address := r.RemoteAddr
	if host, _, err := net.SplitHostPort(address); err == nil {
		address = host
	}
	if s.logins.report(address, time.Now()) {
		s.deps.Events.Add(events.Event{Type: events.LoginFailed, ClientIP: address, Method: r.Method, URI: r.URL.Path,
			Status: http.StatusUnauthorized, UserAgent: r.UserAgent(),
			Message: "A request to the admin API had a missing or wrong token. More from this address in the next minute are only in the WAF's log."})
	}
}
