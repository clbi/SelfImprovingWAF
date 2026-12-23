package server

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"

	"github.com/clbi/SelfImprovingWAF/internal/config"
	"github.com/clbi/SelfImprovingWAF/internal/proxy"
	"github.com/clbi/SelfImprovingWAF/internal/upstream"
	"github.com/clbi/SelfImprovingWAF/internal/web"
)

// runtime is everything that is built from one configuration. It counts the
// requests that use it, so that what they need stays open until they are done.
type runtime struct {
	handler http.Handler
	log     *slog.Logger

	onRetired []func() error // background work, stopped as soon as it is replaced
	onDrained []func() error // resources, closed after the last request

	mu      sync.Mutex // guards the fields below
	active  int
	retired bool
}

// acquire registers a request, unless the runtime has been replaced.
func (rt *runtime) acquire() bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.retired {
		return false
	}
	rt.active++
	return true
}

func (rt *runtime) release() {
	rt.mu.Lock()
	rt.active--
	drained := rt.retired && rt.active == 0
	rt.mu.Unlock()
	if drained {
		rt.run(rt.onDrained)
	}
}

// retire is called once, when the runtime is no longer the current one.
func (rt *runtime) retire() {
	rt.mu.Lock()
	rt.retired = true
	drained := rt.active == 0
	rt.mu.Unlock()
	rt.run(rt.onRetired)
	if drained {
		rt.run(rt.onDrained)
	}
}

func (rt *runtime) run(closers []func() error) {
	for _, c := range closers {
		if err := c(); err != nil {
			rt.log.Warn("could not close a part of the previous configuration", "error", err)
		}
	}
}

func build(cfg *config.Config, log *slog.Logger) (*runtime, error) {
	rt := &runtime{log: log}
	byDomain := map[string]http.Handler{}
	var errs []error
	for _, app := range cfg.Apps {
		handler, err := rt.buildApp(app, log.With("app", app.Name))
		if err != nil {
			errs = append(errs, fmt.Errorf("app %s: %w", app.Name, err))
			continue
		}
		for _, d := range app.Domains {
			byDomain[d] = handler
		}
	}
	if len(errs) > 0 {
		rt.retire()
		return nil, errors.Join(errs...)
	}
	rt.handler = proxy.NewRouter(byDomain)
	return rt, nil
}

func (rt *runtime) buildApp(app config.App, log *slog.Logger) (http.Handler, error) {
	redirects, err := web.NewRedirects(app.RedirectRules())
	if err != nil {
		return nil, err
	}
	headers, err := web.NewHeaders(app.HeadersConfig())
	if err != nil {
		return nil, err
	}

	var handler http.Handler
	if app.Static != nil {
		static, err := web.NewStatic(web.StaticConfig(*app.Static))
		if err != nil {
			return nil, err
		}
		rt.onDrained = append(rt.onDrained, static.Close)
		handler = static
	} else {
		pool, err := upstream.New(app.PoolConfig())
		if err != nil {
			return nil, err
		}
		rt.onRetired = append(rt.onRetired, pool.Close)
		handler = proxy.New(pool, log)
	}

	// The WAF's inspection goes here, inside compression, so that it sees
	// responses uncompressed.
	if app.Compress {
		compress, err := web.NewCompress(web.CompressConfig{})
		if err != nil {
			return nil, err
		}
		handler = compress.Wrap(handler)
	}
	return proxy.AccessLog(log, headers.Wrap(redirects.Wrap(handler))), nil
}
