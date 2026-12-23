// Package server runs the WAF and swaps its configuration without downtime.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/adminapi"
	"github.com/clbi/SelfImprovingWAF/internal/config"
	"github.com/clbi/SelfImprovingWAF/internal/events"
)

// retireTimeout is how long requests on an address that a reload removed may
// take to finish.
const retireTimeout = 5 * time.Minute

// Server serves the apps of the current configuration.
type Server struct {
	logOutput io.Writer
	version   string
	started   time.Time
	file      *adminapi.ConfigFile

	// current is read on every request. A request keeps the runtime it started
	// with, so a reload never changes a request halfway through.
	current atomic.Pointer[runtime]

	mu        sync.Mutex // guards the fields below, and serializes apply
	listeners map[string]*listener
	closed    bool
	services  *services // started by the first apply
}

// kind says what a listener serves.
type kind string

const (
	kindHTTP  kind = "http"
	kindHTTPS kind = "https"
	kindAdmin kind = "admin"
	// kindAdminTLS is the admin API over HTTPS.
	kindAdminTLS kind = "admin over HTTPS"
)

type listener struct {
	http *http.Server
	addr net.Addr
	kind kind
}

// New returns a server that serves nothing until Reload is called.
func New(configPath, version string, logOutput io.Writer) *Server {
	s := &Server{logOutput: logOutput, version: version, started: time.Now(), listeners: map[string]*listener{}}
	s.file = &adminapi.ConfigFile{
		Path: configPath,
		Validate: func(content []byte) error {
			_, err := config.Parse(content)
			return err
		},
		Apply: func(_ context.Context, content []byte) error {
			cfg, err := config.Parse(content)
			if err != nil {
				return err
			}
			return s.apply(cfg)
		},
	}
	return s
}

// Reload reads the configuration file and switches to it. If it returns an
// error, the previous configuration is still in use and no traffic was
// affected.
func (s *Server) Reload(ctx context.Context) error {
	first := s.current.Load() == nil
	if err := s.file.Reload(ctx); err != nil {
		return err
	}
	if first {
		s.services.events.Add(events.Event{Type: events.Started, Message: "version " + s.version})
	} else {
		s.services.events.Add(events.Event{Type: events.ConfigChanged, By: "file"})
	}
	return nil
}

// apply switches to cfg, or fails without changing anything.
func (s *Server) apply(cfg *config.Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("the server is shut down")
	}

	if s.services == nil {
		svc, err := newServices(cfg.DataDir, s.liveLogger(), s.current.Load)
		if err != nil {
			return err
		}
		s.services = svc
	} else if s.services.dataDir != cfg.DataDir {
		return errors.New("data_dir cannot be changed without a restart")
	}
	previous := s.current.Load()
	next, err := build(cfg, newLogger(cfg.Log, s.logOutput), previous, s.services)
	if err != nil {
		return err
	}

	wanted := map[string]kind{cfg.Listen.HTTP: kindHTTP}
	if next.tls != nil {
		wanted[cfg.Listen.HTTPS] = kindHTTPS
	}
	if cfg.Admin.IsEnabled() {
		wanted[cfg.Admin.Listen] = kindAdmin
		if cfg.Admin.TLS != nil {
			wanted[cfg.Admin.Listen] = kindAdminTLS
		} else if !cfg.Admin.IsLocal() {
			next.log.Warn("the admin API is reachable from outside without TLS, so its tokens can be read on the way")
		}
	}
	opened := map[string]net.Listener{}
	abort := func(err error) error {
		for _, ln := range opened {
			ln.Close()
		}
		next.retire()
		return err
	}
	if err := s.buildAdmin(cfg, next); err != nil {
		return abort(err)
	}
	if settings, wanted := cfg.Syslog.SenderConfig(); wanted {
		if _, err := settings.TLS(); err != nil {
			return abort(err)
		}
	}
	for addr, kind := range wanted {
		if l := s.listeners[addr]; l != nil {
			if l.kind != kind {
				return abort(fmt.Errorf("%s cannot change from %s to %s without a restart", addr, l.kind, kind))
			}
			continue
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return abort(fmt.Errorf("listen on %s: %w", addr, err))
		}
		opened[addr] = ln
	}

	// Nothing can fail from here on.
	s.current.Store(next)
	for addr, ln := range opened {
		s.listeners[addr] = s.serve(ln, wanted[addr], next)
	}
	for addr, l := range s.listeners {
		if _, keep := wanted[addr]; !keep {
			delete(s.listeners, addr)
			go retire(l, next.log)
		}
	}
	if next.tls != nil {
		next.tls.Start() // also closes the previous manager
	}
	next.rules.Start()
	if previous != nil {
		previous.retire()
	}
	// Last, so that what the scanner finds goes to the new configuration.
	s.services.apply(cfg)
	automatic, fromFiles := cfg.HTTPSDomains()
	next.log.Info("configuration applied", "apps", len(cfg.Apps), "https_domains", len(automatic)+len(fromFiles))
	return nil
}

// Log returns the logger of the current configuration.
func (s *Server) Log() *slog.Logger {
	if rt := s.current.Load(); rt != nil {
		return rt.log
	}
	return newLogger(config.Log{Level: "info", Format: "json"}, s.logOutput)
}

// Shutdown stops accepting traffic and waits for requests in progress until ctx
// ends. Requests that are still running then are cut off.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.services != nil {
		s.services.close()
	}
	var errs []error
	for _, l := range s.listeners {
		if err := l.http.Shutdown(ctx); err != nil {
			errs = append(errs, err)
			l.http.Close()
		}
	}
	clear(s.listeners)
	if rt := s.current.Load(); rt != nil {
		rt.retire()
	}
	if s.services != nil {
		s.services.sayGoodbye()
	}
	return errors.Join(errs...)
}

// handle passes a request on to the current runtime.
func (s *Server) handle(w http.ResponseWriter, r *http.Request, k kind) {
	for {
		// Only fails if a reload retired the runtime since it was loaded.
		if rt := s.current.Load(); rt.acquire() {
			defer rt.release()
			if k == kindHTTP || k == kindHTTPS { // the admin API has limits of its own
				limitSlowBody(w, r)
				paced := newPacedWriter(w)
				defer paced.finish()
				w = paced
			}
			switch {
			case k == kindHTTPS:
				rt.handler.ServeHTTP(w, r)
			case k == kindHTTP:
				rt.plain.ServeHTTP(w, r)
			case rt.admin != nil:
				rt.admin.ServeHTTP(w, r)
			default:
				http.Error(w, "The admin API is turned off.", http.StatusServiceUnavailable)
			}
			return
		}
	}
}

func (s *Server) serve(ln net.Listener, k kind, rt *runtime) *listener {
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.handle(w, r, k)
		}),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(s.liveLogger().Handler(), slog.LevelDebug),
	}
	if k == kindHTTP || k == kindHTTPS {
		srv.ConnState = s.watchConns
	}
	serve := srv.Serve
	switch k {
	case kindAdminTLS:
		srv.TLSConfig = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if cert := s.current.Load().adminCert; cert != nil {
				return cert, nil
			}
			return nil, errors.New("HTTPS is turned off for the admin API")
		}}
		serve = func(ln net.Listener) error { return srv.ServeTLS(ln, "", "") }
	case kindHTTPS:
		srv.TLSConfig = rt.tls.TLSConfig()
		// The listener outlives the manager it was started with.
		srv.TLSConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if m := s.current.Load().tls; m != nil {
				return m.GetCertificate(hello)
			}
			return nil, errors.New("HTTPS is turned off")
		}
		serve = func(ln net.Listener) error { return srv.ServeTLS(ln, "", "") }
	}
	go func() {
		if err := serve(ln); !errors.Is(err, http.ErrServerClosed) {
			s.Log().Error("listener stopped", "address", ln.Addr().String(), "error", err)
		}
	}()
	return &listener{http: srv, addr: ln.Addr(), kind: k}
}

func retire(l *listener, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), retireTimeout)
	defer cancel()
	if err := l.http.Shutdown(ctx); err != nil {
		log.Warn("cut off requests on a removed address", "address", l.addr.String(), "error", err)
		l.http.Close()
	}
}
