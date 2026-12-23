// Package proxy sends each request to the application that owns its domain.
package proxy

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"

	"github.com/clbi/SelfImprovingWAF/internal/upstream"
)

// New returns a handler that forwards requests through transport, which decides
// which upstream each one goes to. The Host header is passed on unchanged.
// X-Forwarded-* headers from the client are replaced, so that a client cannot
// fake its address. What a trusted proxy said is kept, see TrustedProxies.
func New(transport http.RoundTripper, log *slog.Logger) http.Handler {
	return &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.Host = r.In.Host
			r.SetXForwarded()
			if proto := ForwardedProto(r.In); proto != "" {
				r.Out.Header.Set("X-Forwarded-Proto", proto)
			}
		},
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() != nil {
				// The client went away, so nobody reads the answer.
				w.WriteHeader(499)
				return
			}
			log.Error("upstream request failed", "error", err)
			status := http.StatusBadGateway
			var netErr net.Error
			switch {
			case errors.Is(err, upstream.ErrNoUpstream):
				status = http.StatusServiceUnavailable
			case errors.As(err, &netErr) && netErr.Timeout():
				status = http.StatusGatewayTimeout
			}
			http.Error(w, http.StatusText(status), status)
		},
	}
}

// Router picks the application by the domain in the Host header.
type Router struct{ apps Domains[http.Handler] }

// NewRouter takes the handler of each domain, as NewDomains does.
func NewRouter(byDomain map[string]http.Handler) *Router {
	return &Router{NewDomains(byDomain)}
}

func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h, ok := rt.apps.Find(r.Host)
	if !ok {
		http.Error(w, "No application is configured for this domain.", http.StatusMisdirectedRequest)
		return
	}
	h.ServeHTTP(w, r)
}

// Domains finds what belongs to a domain.
type Domains[T any] struct{ exact, wildcard map[string]T }

// NewDomains takes lowercase domains without a trailing dot. "*.example.com"
// matches exactly one label in place of the star, and an exact domain wins.
func NewDomains[T any](byDomain map[string]T) Domains[T] {
	d := Domains[T]{exact: map[string]T{}, wildcard: map[string]T{}}
	for domain, v := range byDomain {
		if parent, ok := strings.CutPrefix(domain, "*."); ok {
			d.wildcard[parent] = v
		} else {
			d.exact[domain] = v
		}
	}
	return d
}

// Find takes the value of a Host header.
func (d Domains[T]) Find(host string) (T, bool) {
	host = Hostname(host)
	v, ok := d.exact[host]
	if !ok {
		if _, parent, found := strings.Cut(host, "."); found {
			v, ok = d.wildcard[parent]
		}
	}
	return v, ok
}

// Hostname turns a Host header into the form that domains are configured in.
func Hostname(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	return strings.TrimSuffix(strings.ToLower(host), ".")
}
