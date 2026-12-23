package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"sync"

	"github.com/clbi/SelfImprovingWAF/internal/appmap"
	"github.com/clbi/SelfImprovingWAF/internal/autotls"
	"github.com/clbi/SelfImprovingWAF/internal/config"
	"github.com/clbi/SelfImprovingWAF/internal/proxy"
	"github.com/clbi/SelfImprovingWAF/internal/rules"
	"github.com/clbi/SelfImprovingWAF/internal/upstream"
	"github.com/clbi/SelfImprovingWAF/internal/web"
)

// runtime is everything that is built from one configuration. It counts the
// requests that use it, so that what they need stays open until they are done.
type runtime struct {
	handler http.Handler     // for HTTPS, and for domains without it
	plain   http.Handler     // for plain HTTP, where domains with HTTPS redirect
	admin   http.Handler     // nil when the admin API is turned off
	tls     *autotls.Manager // nil when no domain has HTTPS
	apps    map[string]config.App
	// adminCert is nil when the admin API has no TLS.
	adminCert *tls.Certificate
	maps      map[string]*appmap.Learner // by app
	rules     *rules.Engine
	log       *slog.Logger

	trusted      []netip.Prefix
	visitorLimit int // not above 0 when there is no limit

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

// build prepares cfg without affecting previous, which is nil the first time.
func build(cfg *config.Config, log *slog.Logger, previous *runtime, svc *services) (*runtime, error) {
	rt := &runtime{log: log, apps: map[string]config.App{}, maps: map[string]*appmap.Learner{}}
	if err := rt.buildLearning(cfg, svc); err != nil {
		rt.retire()
		return nil, err
	}
	byDomain := map[string]http.Handler{}
	var errs []error
	for _, app := range cfg.Apps {
		handler, err := rt.buildApp(app, log.With("app", app.Name), svc, cfg.TrustedNetworks())
		if err != nil {
			errs = append(errs, fmt.Errorf("app %s: %w", app.Name, err))
			continue
		}
		for _, d := range app.Domains {
			byDomain[d] = handler
		}
	}
	if err := rt.buildTLS(cfg, previous); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		rt.retire()
		return nil, errors.Join(errs...)
	}
	router := proxy.VisitorHeaders(proxy.NewRouter(byDomain))
	plain := router
	if rt.tls != nil {
		redirect := rt.tls.HTTPHandler(router)
		plain = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// A visitor who already uses HTTPS, up to a proxy in front of the
			// WAF, would be redirected forever.
			if proxy.ForwardedProto(r) == "https" {
				router.ServeHTTP(w, r)
				return
			}
			redirect.ServeHTTP(w, r)
		})
	}
	trusted := proxy.TrustedProxies(cfg.TrustedNetworks())
	observe := observer(cfg, svc.requests.list)
	rt.trusted, rt.visitorLimit = trusted, cfg.Limits.PerVisitor
	rt.handler = trusted.Resolve(observe(rt.limitRequests(&svc.limits.requests, router)))
	rt.plain = trusted.Resolve(observe(rt.limitRequests(&svc.limits.requests, plain)))
	return rt, nil
}

func (rt *runtime) buildTLS(cfg *config.Config, previous *runtime) error {
	automatic, fromFiles := cfg.HTTPSDomains()
	if len(automatic)+len(fromFiles) == 0 {
		return nil
	}
	settings := autotls.Config{
		Domains:      automatic,
		FileDomains:  fromFiles,
		CertDir:      cfg.TLS.CertificateDir,
		StorageDir:   filepath.Join(cfg.DataDir, "tls"),
		Email:        cfg.TLS.Email,
		DirectoryURL: cfg.TLS.DirectoryURL,
		CAFile:       cfg.TLS.CAFile,
		Logger:       rt.log,
	}
	if previous != nil {
		settings.Previous = previous.tls
	}
	manager, err := autotls.New(settings)
	if err != nil {
		return err
	}
	rt.tls = manager
	rt.onRetired = append(rt.onRetired, func() error { manager.Close(); return nil })
	return nil
}

func (rt *runtime) buildApp(app config.App, log *slog.Logger, svc *services, trusted []netip.Prefix) (http.Handler, error) {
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
		settings, err := app.PoolConfig()
		if err != nil {
			return nil, err
		}
		pool, err := upstream.New(settings)
		if err != nil {
			return nil, err
		}
		rt.onRetired = append(rt.onRetired, pool.Close)
		handler = proxy.New(pool, log)
		if slices.ContainsFunc(app.Upstreams, func(u config.Upstream) bool { return hasPath(u.URL) }) {
			handler = proxy.StayBelow(handler)
		}
	}

	// The map is closest to the app, so that it only learns from requests that
	// everything else let through.
	handler, err = rt.rules.Middleware(app.Name, rt.maps[app.Name].Middleware(handler))
	if err != nil {
		return nil, err
	}
	handler, err = rt.buildProtection(app, log, svc.events, readOnce(handler))
	if err != nil {
		return nil, err
	}

	// Compression is outside the inspection, which then sees responses
	// uncompressed.
	if app.Compress {
		compress, err := web.NewCompress(web.CompressConfig{})
		if err != nil {
			return nil, err
		}
		handler = compress.Wrap(handler)
	}
	handler = svc.blocks.Middleware(app.Name, trusted, log, proxy.Clean(headers.Wrap(redirects.Wrap(handler))))
	if networks := app.ConnectNetworks(); len(networks) > 0 {
		handler = proxy.OnlyFrom(networks, handler)
	}
	return proxy.AccessLog(log, appmap.MaskPath, handler), nil
}

// hasPath reports whether an upstream is more than a scheme and a host.
func hasPath(upstream string) bool {
	u, err := url.Parse(upstream)
	return err == nil && u.Path != "" && u.Path != "/"
}
