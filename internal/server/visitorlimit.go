package server

import (
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// visitorLimits keep one visitor from using up the WAF or the app. They live as
// long as the server, so that a reload forgets nobody.
type visitorLimits struct {
	conns    visitorCount
	requests visitorCount
}

// visitorCount counts what each visitor has open.
type visitorCount struct {
	mu     sync.Mutex
	open   map[netip.Prefix]int
	warned time.Time
}

// visitorOf returns the address that is counted, or for IPv6 the /64 network,
// since that is what one visitor normally has.
func visitorOf(remoteAddr string) netip.Prefix {
	ap, _ := netip.ParseAddrPort(remoteAddr)
	addr := ap.Addr().Unmap().WithZone("")
	bits := addr.BitLen()
	if addr.Is6() {
		bits = 64
	}
	p, _ := addr.Prefix(bits) // all addresses that cannot be read count as one
	return p
}

// enter returns how many the visitor has open, with the new one. Each call
// needs a call of leave.
func (c *visitorCount) enter(visitor netip.Prefix) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open == nil {
		c.open = map[netip.Prefix]int{}
	}
	c.open[visitor]++
	return c.open[visitor]
}

func (c *visitorCount) leave(visitor netip.Prefix) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open[visitor]--; c.open[visitor] <= 0 {
		delete(c.open, visitor)
	}
}

// warn logs at most once a minute, so that the log cannot be flooded.
func (c *visitorCount) warn(log *slog.Logger, what string, visitor netip.Prefix, limit int) {
	c.mu.Lock()
	due := time.Since(c.warned) >= time.Minute
	if due {
		c.warned = time.Now()
	}
	c.mu.Unlock()
	if due {
		log.Warn("a visitor has too many "+what+" at once; if this is a proxy, list it in trusted_proxies",
			"client", visitor.String(), "limit", limit)
	}
}

// watchConns closes new connections from a visitor who has too many. Trusted
// proxies carry many visitors, so only the requests through them are counted.
func (s *Server) watchConns(conn net.Conn, state http.ConnState) {
	counted := &s.services.limits.conns
	visitor := visitorOf(conn.RemoteAddr().String())
	switch state {
	case http.StateNew:
		rt := s.current.Load()
		if n := counted.enter(visitor); rt.visitorLimit > 0 && n > rt.visitorLimit && !trusts(rt.trusted, visitor) {
			counted.warn(rt.log, "connections", visitor, rt.visitorLimit)
			conn.Close() // which leads to StateClosed
		}
	case http.StateHijacked, http.StateClosed: // a WebSocket still counts as a request
		counted.leave(visitor)
	}
}

// limitRequests refuses requests from a visitor who has too many in progress.
// It must be inside TrustedProxies.Resolve.
func (rt *runtime) limitRequests(counted *visitorCount, next http.Handler) http.Handler {
	if rt.visitorLimit <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		visitor := visitorOf(r.RemoteAddr)
		defer counted.leave(visitor)
		// A trusted proxy's own address means that it did not name the visitor.
		if n := counted.enter(visitor); n > rt.visitorLimit && !trusts(rt.trusted, visitor) {
			counted.warn(rt.log, "requests", visitor, rt.visitorLimit)
			w.Header().Set("Retry-After", "10")
			http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func trusts(trusted []netip.Prefix, visitor netip.Prefix) bool {
	return slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Overlaps(visitor) })
}
