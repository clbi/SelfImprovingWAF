package adminapi

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const minTokenLength = 32

var errTokenRequired = errors.New("listening on an address that is not loopback requires a token")

// Access is what a client may do. Each level includes the ones before it.
type Access string

const (
	// AccessRead reads everything but the configuration, whose header settings
	// can hold credentials for an app. It changes nothing.
	AccessRead Access = "read"
	// AccessOperate also decides on rules, blocks addresses, starts scans and
	// sends deploy signals.
	AccessOperate Access = "operate"
	// AccessFull also deletes examples, and reads and replaces the configuration.
	AccessFull Access = "full"
)

var accessLevels = []Access{AccessRead, AccessOperate, AccessFull}

// Valid reports whether a is a known level.
func (a Access) Valid() bool { return slices.Contains(accessLevels, a) }

func (a Access) includes(need Access) bool {
	return a.Valid() && slices.Index(accessLevels, a) >= slices.Index(accessLevels, need)
}

// Names in the log for those who are not a client in the configuration.
const (
	OwnerName = "owner" // uses Config.Token
	LocalName = "local" // needs no token
)

// caller is who sent a request.
type caller struct {
	name      string
	access    Access
	tokenHash [sha256.Size]byte
}

type callerKey struct{}

func callerOf(r *http.Request) *caller {
	c, _ := r.Context().Value(callerKey{}).(*caller)
	return c
}

// access decides which requests reach the API at all.
type access struct {
	hosts   map[string]bool
	callers []*caller // empty when no token is needed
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

	clients := slices.Clone(cfg.Clients)
	if cfg.Token != "" {
		clients = append(clients, Client{Name: OwnerName, Token: cfg.Token, Access: AccessFull})
	}
	for _, c := range clients {
		if err := a.addCaller(c); err != nil {
			return a, err
		}
	}
	loopback := strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
	if !loopback && len(a.callers) == 0 {
		return a, errTokenRequired
	}
	return a, nil
}

func (a *access) addCaller(c Client) error {
	if err := checkToken(c.Token); err != nil {
		return fmt.Errorf("client %q: %w", c.Name, err)
	}
	if c.Name == "" || !c.Access.Valid() {
		return fmt.Errorf("client %q: a name and a valid access level are required", c.Name)
	}
	added := &caller{name: c.Name, access: c.Access, tokenHash: sha256.Sum256([]byte(c.Token))}
	for _, other := range a.callers {
		if other.name == added.name {
			return fmt.Errorf("two clients are named %q", c.Name)
		}
		// Otherwise it would be unclear who did what, and with what access.
		if other.tokenHash == added.tokenHash {
			return fmt.Errorf("clients %q and %q have the same token", other.name, c.Name)
		}
	}
	a.callers = append(a.callers, added)
	return nil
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

// identify returns who sent the request, or nil if the token is missing or wrong.
func (a *access) identify(r *http.Request) *caller {
	if len(a.callers) == 0 {
		return &caller{name: LocalName, access: AccessFull}
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	// Hashing first makes the comparison take the same time for any length.
	got := sha256.Sum256([]byte(token))
	var found *caller
	for _, c := range a.callers {
		if subtle.ConstantTimeCompare(got[:], c.tokenHash[:]) == 1 {
			found = c
		}
	}
	if !strings.EqualFold(scheme, "Bearer") {
		return nil
	}
	return found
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
		from := s.access.identify(r)
		switch {
		case len(s.access.callers) == 0 && !arrivedOnLoopback(r):
			refused = errorf(http.StatusForbidden, "token_required", "without a token, the API only answers on loopback")
		case !s.access.hostAllowed(r.Host):
			refused = errorf(http.StatusForbidden, "host_not_allowed", "the Host header is not an allowed admin host")
		case foreignOrigin(r):
			refused = errorf(http.StatusForbidden, "foreign_origin", "requests from other sites are not allowed")
		case from == nil:
			w.Header().Set("WWW-Authenticate", "Bearer")
			s.loginFailed(r)
			refused = errorf(http.StatusUnauthorized, "unauthorized", "a valid bearer token is required")
		}
		if refused != nil {
			s.log.Warn("admin request refused", "reason", refused.code, "remote", r.RemoteAddr)
			writeError(w, refused)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, s.maxBody)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, from)))
	})
}
