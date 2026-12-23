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

	"github.com/clbi/SelfImprovingWAF/internal/config"
)

// retireTimeout is how long requests on an address that a reload removed may
// take to finish.
const retireTimeout = 5 * time.Minute

// Server serves the apps of the current configuration.
type Server struct {
	logOutput io.Writer

	// current is read on every request. A request keeps the runtime it started
	// with, so a reload never changes a request halfway through.
	current atomic.Pointer[runtime]

	mu        sync.Mutex // guards the fields below, and serializes Apply
	listeners map[string]*listener
	closed    bool
	services  *services // started by the first Apply
}

type listener struct {
	http   *http.Server
	addr   net.Addr
	secure bool // whether it speaks HTTPS
}

// New returns a server that serves nothing until Apply is called.
func New(logOutput io.Writer) *Server {
	return &Server{logOutput: logOutput, listeners: map[string]*listener{}}
}

// Apply switches to cfg. If it returns an error, the previous configuration is
// still in use and no traffic was affected.
func (s *Server) Apply(cfg *config.Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("the server is shut down")
	}

	previous := s.current.Load()
	next, err := build(cfg, newLogger(cfg.Log, s.logOutput), previous)
	if err != nil {
		return err
	}
	if s.services == nil {
		s.services = newServices(cfg.DataDir, s.liveLogger())
	} else if s.services.dataDir != cfg.DataDir {
		next.retire()
		return errors.New("data_dir cannot be changed without a restart")
	}

	wanted := map[string]bool{cfg.Listen.HTTP: false} // address to whether it is HTTPS
	if next.tls != nil {
		wanted[cfg.Listen.HTTPS] = true
	}
	opened := map[string]net.Listener{}
	abort := func(err error) error {
		for _, ln := range opened {
			ln.Close()
		}
		next.retire()
		return err
	}
	for addr, secure := range wanted {
		if l := s.listeners[addr]; l != nil {
			if l.secure != secure {
				return abort(fmt.Errorf("%s cannot switch between HTTP and HTTPS without a restart", addr))
			}
			continue
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return abort(fmt.Errorf("listen on %s: %w", addr, err))
		}
		opened[addr] = ln
	}
	if err := s.services.apply(cfg); err != nil {
		return abort(err)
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
	if previous != nil {
		previous.retire()
	}
	next.log.Info("configuration applied", "apps", len(cfg.Apps), "https_domains", len(cfg.HTTPSDomains()))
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
	return errors.Join(errs...)
}

// handle passes a request on to the current runtime.
func (s *Server) handle(w http.ResponseWriter, r *http.Request, secure bool) {
	for {
		// Only fails if a reload retired the runtime since it was loaded.
		if rt := s.current.Load(); rt.acquire() {
			defer rt.release()
			if secure {
				rt.handler.ServeHTTP(w, r)
			} else {
				rt.plain.ServeHTTP(w, r)
			}
			return
		}
	}
}

func (s *Server) serve(ln net.Listener, secure bool, rt *runtime) *listener {
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.handle(w, r, secure)
		}),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(s.liveLogger().Handler(), slog.LevelDebug),
	}
	serve := srv.Serve
	if secure {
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
	return &listener{http: srv, addr: ln.Addr(), secure: secure}
}

func retire(l *listener, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), retireTimeout)
	defer cancel()
	if err := l.http.Shutdown(ctx); err != nil {
		log.Warn("cut off requests on a removed address", "address", l.addr.String(), "error", err)
		l.http.Close()
	}
}
