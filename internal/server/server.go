// Package server runs the WAF and swaps its configuration without downtime.
package server

import (
	"context"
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
	http *http.Server
	addr net.Addr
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

	next, err := build(cfg, newLogger(cfg.Log, s.logOutput))
	if err != nil {
		return err
	}
	if s.services == nil {
		s.services = newServices(cfg.DataDir, s.liveLogger())
	} else if s.services.dataDir != cfg.DataDir {
		next.retire()
		return errors.New("data_dir cannot be changed without a restart")
	}
	addr := cfg.Listen.HTTP
	var opened net.Listener
	if s.listeners[addr] == nil {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			next.retire()
			return fmt.Errorf("listen on %s: %w", addr, err)
		}
		opened = ln
	}
	if err := s.services.apply(cfg); err != nil {
		next.retire()
		if opened != nil {
			opened.Close()
		}
		return err
	}

	// Nothing can fail from here on.
	previous := s.current.Swap(next)
	if opened != nil {
		s.listeners[addr] = s.serve(opened, next.log)
	}
	for a, l := range s.listeners {
		if a != addr {
			delete(s.listeners, a)
			go retire(l, next.log)
		}
	}
	if previous != nil {
		previous.retire()
	}
	next.log.Info("configuration applied", "apps", len(cfg.Apps), "http", addr)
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

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for {
		// Only fails if a reload retired the runtime since it was loaded.
		if rt := s.current.Load(); rt.acquire() {
			defer rt.release()
			rt.handler.ServeHTTP(w, r)
			return
		}
	}
}

func (s *Server) serve(ln net.Listener, log *slog.Logger) *listener {
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	go func() {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			s.Log().Error("listener stopped", "address", ln.Addr().String(), "error", err)
		}
	}()
	return &listener{http: srv, addr: ln.Addr()}
}

func retire(l *listener, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), retireTimeout)
	defer cancel()
	if err := l.http.Shutdown(ctx); err != nil {
		log.Warn("cut off requests on a removed address", "address", l.addr.String(), "error", err)
		l.http.Close()
	}
}
