// Package adminapi is the WAF's admin API: it lets a person and other programs
// read the map, decide on rules and change settings while the WAF runs.
//
// The API must have a listener of its own and never be served on an app's
// domain. The endpoints are documented in docs/admin-api.md.
package adminapi

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"
)

// DefaultListen is the address to use when none is configured.
const DefaultListen = "127.0.0.1:9180"

const (
	defaultMaxBodyBytes = 1 << 20
	readTimeout         = 30 * time.Second
	writeTimeout        = 2 * time.Minute // a replay can take a while
)

// Config is the admin API's part of the WAF's configuration.
type Config struct {
	// Listen is the host:port address that the API will be served on. Empty
	// means DefaultListen. Anything but loopback requires a token.
	Listen string
	// AllowedHosts are names or IP addresses, without port, that clients may
	// use in addition to localhost and the host in Listen.
	AllowedHosts []string
	// Token is the owner's bearer token, already read from its file or
	// environment variable. It gives full access.
	Token string
	// Clients are other programs with tokens of their own. If there is a Token
	// or a client, a token is required on loopback too.
	Clients []Client
	// MaxBodyBytes limits request bodies. Zero means 1 MiB.
	MaxBodyBytes int64
}

// Client is a program that may use the API.
type Client struct {
	// Name is written to the log with every change the client makes.
	Name   string
	Token  string
	Access Access
}

// API is the admin API as an http.Handler. It runs nothing in the background,
// so it can be dropped without being closed when the WAF reloads.
type API struct {
	maxBody int64
	access  access
	deps    Deps
	log     *slog.Logger
	handler http.Handler
	logins  failedLogins
}

// New checks the configuration. It fails if the address is not loopback and
// there is no token, in which case the WAF must not start.
func New(cfg Config, deps Deps, log *slog.Logger) (*API, error) {
	if deps.Apps == nil || deps.Map == nil || deps.Examples == nil || deps.Rules == nil ||
		deps.Scanner == nil || deps.Deploys == nil || deps.Notifications == nil || deps.Events == nil || deps.Blocks == nil || deps.Config == nil {
		return nil, errors.New("admin API: a dependency is missing")
	}
	if cfg.Listen == "" {
		cfg.Listen = DefaultListen
	}
	if cfg.MaxBodyBytes < 0 {
		return nil, errors.New("admin API: the body limit is negative")
	}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	acc, err := newAccess(cfg)
	if err != nil {
		return nil, fmt.Errorf("admin API: %w", err)
	}
	a := &API{maxBody: cfg.MaxBodyBytes, access: acc, deps: deps, log: log}
	a.handler = a.guard(a.routes())
	return a, nil
}

// ServeHTTP runs the access checks and then answers the request.
func (s *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Set here so that they apply whatever server the API runs on. A writer
	// without support for deadlines is only seen in tests.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(readTimeout))
	_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
	s.handler.ServeHTTP(w, r)
}
