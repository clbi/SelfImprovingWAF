// Package proxy sends each request to the application that owns its domain.
package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

// Upstream forwards requests to one application server.
type Upstream struct {
	proxy     *httputil.ReverseProxy
	transport *http.Transport
}

// NewUpstream returns a handler that forwards to target. The Host header is
// passed on unchanged. X-Forwarded-* headers from the client are replaced, so
// that a client cannot fake its address.
func NewUpstream(target *url.URL, log *slog.Logger) *Upstream {
	transport := &http.Transport{
		// Proxy is left out on purpose: HTTP_PROXY must not redirect app traffic.
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		ForceAttemptHTTP2:     true,
		// The client and the app negotiate compression themselves.
		DisableCompression: true,
	}
	return &Upstream{
		transport: transport,
		proxy: &httputil.ReverseProxy{
			Transport: transport,
			Rewrite: func(r *httputil.ProxyRequest) {
				r.SetURL(target)
				r.Out.Host = r.In.Host
				r.SetXForwarded()
			},
			ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				if r.Context().Err() != nil {
					// The client went away, so nobody reads the answer.
					w.WriteHeader(499)
					return
				}
				log.Error("upstream request failed", "upstream", target.Host, "error", err)
				status := http.StatusBadGateway
				var timeout net.Error
				if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
					status = http.StatusGatewayTimeout
				}
				http.Error(w, http.StatusText(status), status)
			},
		},
	}
}

func (u *Upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) { u.proxy.ServeHTTP(w, r) }

// Close drops idle connections. Requests in progress are not affected.
func (u *Upstream) Close() { u.transport.CloseIdleConnections() }

// Router picks a handler by the request's host.
type Router struct {
	exact    map[string]http.Handler
	wildcard map[string]http.Handler
}

// NewRouter takes lowercase domains without a trailing dot. "*.example.com"
// matches exactly one label in place of the star, and an exact domain wins.
func NewRouter(byDomain map[string]http.Handler) *Router {
	r := &Router{exact: map[string]http.Handler{}, wildcard: map[string]http.Handler{}}
	for domain, h := range byDomain {
		if parent, ok := strings.CutPrefix(domain, "*."); ok {
			r.wildcard[parent] = h
		} else {
			r.exact[domain] = h
		}
	}
	return r
}

func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := Hostname(r.Host)
	h, ok := rt.exact[host]
	if !ok {
		if _, parent, found := strings.Cut(host, "."); found {
			h, ok = rt.wildcard[parent]
		}
	}
	if !ok {
		http.Error(w, "No application is configured for this domain.", http.StatusMisdirectedRequest)
		return
	}
	h.ServeHTTP(w, r)
}

// Hostname turns a Host header into the form that domains are configured in.
func Hostname(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	return strings.TrimSuffix(strings.ToLower(host), ".")
}
