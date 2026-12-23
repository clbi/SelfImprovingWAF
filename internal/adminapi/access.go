package adminapi

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

const minTokenLength = 32

var errTokenRequired = errors.New("listening on an address that is not loopback requires a token")

// access decides which requests reach the API at all.
type access struct {
	hosts     map[string]bool
	hasToken  bool
	tokenHash [sha256.Size]byte
}

func newAccess(cfg Config) (access, error) {
	a := access{hosts: map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}}

	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return a, fmt.Errorf("listen address: %w", err)
	}
	ip := net.ParseIP(host)
	if host != "" && (ip == nil || !ip.IsUnspecified()) {
		a.hosts[normalizeHost(host)] = true
	}
	for _, h := range cfg.AllowedHosts {
		name := normalizeHost(h)
		if name == "" || strings.ContainsAny(name, "*/ ") ||
			(strings.Contains(name, ":") && net.ParseIP(name) == nil) {
			return a, fmt.Errorf("allowed host %q must be a name or IP address without port", h)
		}
		a.hosts[name] = true
	}

	if cfg.Token != "" {
		if err := checkToken(cfg.Token); err != nil {
			return a, err
		}
		a.hasToken = true
		a.tokenHash = sha256.Sum256([]byte(cfg.Token))
	}
	loopback := strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
	if !loopback && !a.hasToken {
		return a, errTokenRequired
	}
	return a, nil
}

func checkToken(token string) error {
	if len(token) < minTokenLength {
		return fmt.Errorf("the token must be at least %d characters", minTokenLength)
	}
	for _, c := range []byte(token) {
		if c <= ' ' || c > '~' {
			return errors.New("the token must be printable ASCII without spaces")
		}
	}
	return nil
}

// normalizeHost turns a host without port into the form used in access.hosts.
func normalizeHost(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

// hostAllowed stops DNS rebinding, where a web page's own domain is pointed at
// the admin address.
func (a *access) hostAllowed(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return a.hosts[normalizeHost(host)]
}

// foreignOrigin reports whether the request comes from another site's page.
func foreignOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
	default:
		return true
	}
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return false
	}
	u, err := url.Parse(origins[0])
	return len(origins) > 1 || err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		!strings.EqualFold(u.Host, r.Host)
}

func (a *access) tokenOK(r *http.Request) bool {
	if !a.hasToken {
		return true
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	// Hashing first makes the comparison take the same time for any length.
	got := sha256.Sum256([]byte(token))
	return strings.EqualFold(scheme, "Bearer") && subtle.ConstantTimeCompare(got[:], a.tokenHash[:]) == 1
}

// arrivedOnLoopback looks at the address the connection was made to. New has
// already checked the configured address, but a name such as localhost can
// resolve to anything, and the caller owns the listener.
func arrivedOnLoopback(r *http.Request) bool {
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	return ok && addr.IP.IsLoopback()
}

// guard runs the access checks before anything else sees the request.
func (s *API) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		var refused *apiError
		switch {
		case !s.access.hasToken && !arrivedOnLoopback(r):
			refused = errorf(http.StatusForbidden, "token_required", "without a token, the API only answers on loopback")
		case !s.access.hostAllowed(r.Host):
			refused = errorf(http.StatusForbidden, "host_not_allowed", "the Host header is not an allowed admin host")
		case foreignOrigin(r):
			refused = errorf(http.StatusForbidden, "foreign_origin", "requests from other sites are not allowed")
		case !s.access.tokenOK(r):
			w.Header().Set("WWW-Authenticate", "Bearer")
			refused = errorf(http.StatusUnauthorized, "unauthorized", "a valid bearer token is required")
		}
		if refused != nil {
			s.log.Warn("admin request refused", "reason", refused.code, "remote", r.RemoteAddr)
			writeError(w, refused)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, s.maxBody)
		next.ServeHTTP(w, r)
	})
}
