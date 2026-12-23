// Package autotls gives the WAF automatic HTTPS: it obtains a certificate for
// every configured domain from an ACME certificate authority (Let's Encrypt by
// default), stores it on disk, renews it in good time and redirects plain HTTP
// to HTTPS.
//
// Typical use:
//
//	m, err := autotls.New(autotls.Config{Domains: domains, StorageDir: "/data/tls"})
//	m.Start()
//	defer m.Close()
//	plain := &http.Server{Addr: ":80", Handler: m.HTTPHandler(nil)}
//	secure := &http.Server{Addr: ":443", Handler: app, TLSConfig: m.TLSConfig()}
//	go plain.ListenAndServe()
//	secure.ListenAndServeTLS("", "")
//
// To apply a new configuration, create a manager with Config.Previous set to the
// one in use, point the listeners at it and call Start.
//
// The authority proves that we control a domain by connecting to it on port 80
// (http-01) or port 443 (tls-alpn-01). At least one must be reachable from the
// internet; when one fails the next attempt uses the other. Wildcard names need
// DNS access, so their certificates can only come from files.
//
// Obtaining a certificate accepts the authority's terms of service on the
// operator's behalf. The address of the terms is logged.
package autotls

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/net/idna"
)

// Config describes which certificates to manage and how.
type Config struct {
	// Domains are the host names to serve over HTTPS. Each gets its own
	// certificate. Internationalised names such as "räksmörgås.se" are fine.
	Domains []string

	// CertDir is an optional folder with certificates that were obtained in
	// another way, see LoadFiles. They are used for the domains they cover, and
	// the authority is not asked for a new one until a third of the lifetime
	// remains. The folder is read again every hour. When there are several
	// certificates for a domain, the one that expires last is used.
	CertDir string

	// FileDomains are served over HTTPS too, but only with certificates from
	// CertDir. They can be wildcards, which match one label.
	FileDomains []string

	// StorageDir holds the account key and the certificates. It must survive
	// restarts, or every restart asks the authority for new certificates and
	// soon hits its rate limits.
	StorageDir string

	// Email is an optional contact address given to the authority.
	Email string

	// DirectoryURL is the ACME directory of the authority.
	// Empty means Let's Encrypt production.
	DirectoryURL string

	// CAFile is an optional PEM file with extra roots to trust when talking to
	// the authority itself, for a private one.
	CAFile string

	// HTTPSPort is the public port HTTP requests are redirected to.
	// Zero means 443.
	HTTPSPort int

	// Previous is the manager that this one replaces, if any. Domains in both
	// keep their certificate and their place in the renewal and retry schedule,
	// so that reloading often does not contact the authority more often. It has
	// no effect if the storage directory or authority differs. Previous keeps
	// working until Start is called.
	Previous *Manager

	// Logger receives progress and errors. Nil means slog.Default().
	Logger *slog.Logger
}

const (
	maxConcurrentIssues = 4
	issueTimeout        = 3 * time.Minute
	// Waits are cut into pieces this long so that a machine that was suspended,
	// or whose clock was corrected, notices a due renewal.
	maxSleep = time.Hour
)

// Manager keeps certificates for a set of domains. Its methods are safe for
// concurrent use.
type Manager struct {
	log       *slog.Logger
	httpsPort int
	store     *store
	certDir   string
	files     []*tls.Certificate // what was in certDir at first
	fileOnly  map[string]bool    // domains that the authority is never asked about
	slots     chan struct{}

	// issue obtains a new certificate. Attempt counts the consecutive failures
	// before this one. It is a field so that tests can replace the authority.
	issue func(ctx context.Context, domain string, attempt int) (*tls.Certificate, error)

	challenges challenges

	mu       sync.RWMutex
	domains  map[string]*domain
	cancels  map[string]context.CancelFunc // stops the upkeep of one domain
	previous *Manager                      // nil once started
	started  bool
	closed   bool
	wg       sync.WaitGroup
}

// domain is the state of one managed name. A manager and the one it replaces
// share it. All fields but name are guarded by mu.
type domain struct {
	name string

	mu       sync.RWMutex
	cert     *tls.Certificate
	next     time.Time // when to contact the authority next; zero means now
	failures int
	lastErr  error
	warned   bool // that a certificate from a file is due for renewal
}

// New validates cfg, prepares the storage directory and loads the certificates
// already in it. It does not contact the authority; Start does.
func New(cfg Config) (*Manager, error) {
	if cfg.StorageDir == "" {
		return nil, errors.New("autotls: StorageDir is required")
	}
	if cfg.HTTPSPort < 0 || cfg.HTTPSPort > 65535 {
		return nil, fmt.Errorf("autotls: invalid HTTPSPort %d", cfg.HTTPSPort)
	}
	if cfg.HTTPSPort == 0 {
		cfg.HTTPSPort = 443
	}
	if cfg.DirectoryURL == "" {
		cfg.DirectoryURL = acme.LetsEncryptURL
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	st, err := newStore(cfg.StorageDir, cfg.DirectoryURL)
	if err != nil {
		return nil, fmt.Errorf("autotls: %w", err)
	}
	m := &Manager{
		log:       cfg.Logger,
		httpsPort: cfg.HTTPSPort,
		store:     st,
		certDir:   cfg.CertDir,
		fileOnly:  map[string]bool{},
		slots:     make(chan struct{}, maxConcurrentIssues),
		domains:   map[string]*domain{},
		cancels:   map[string]context.CancelFunc{},
		previous:  cfg.Previous,
	}
	iss, err := newIssuer(cfg, st, &m.challenges)
	if err != nil {
		return nil, fmt.Errorf("autotls: %w", err)
	}
	m.issue = iss.issue
	for _, n := range cfg.FileDomains {
		parent, isWildcard := strings.CutPrefix(n, "*.")
		name, err := normalize(parent)
		if err != nil {
			return nil, fmt.Errorf("autotls: %w", err)
		}
		if isWildcard {
			name = "*." + name
		}
		m.fileOnly[name] = true
	}
	if m.certDir != "" {
		if m.files, err = LoadFiles(m.certDir); err != nil {
			return nil, fmt.Errorf("autotls: %w", err)
		}
	}
	if err := m.SetDomains(cfg.Domains); err != nil {
		return nil, err
	}
	return m, nil
}

// SetDomains replaces Config.Domains without disturbing the ones that stay. If any name is invalid nothing changes. Certificates of removed
// domains remain on disk and are used again if the domain comes back.
func (m *Manager) SetDomains(names []string) error {
	wanted := map[string]bool{}
	for _, n := range names {
		name, err := normalize(n)
		if err != nil {
			return fmt.Errorf("autotls: %w", err)
		}
		wanted[name] = true
	}
	maps.Copy(wanted, m.fileOnly)

	m.mu.Lock()
	defer m.mu.Unlock()
	for name := range m.domains {
		if !wanted[name] {
			if cancel := m.cancels[name]; cancel != nil {
				cancel()
			}
			delete(m.cancels, name)
			delete(m.domains, name)
		}
	}
	for name := range wanted {
		if m.domains[name] != nil {
			continue
		}
		d := m.inherit(name)
		if d == nil {
			d = &domain{name: name}
			if !m.fileOnly[name] {
				cert, err := m.store.loadCert(name)
				if err != nil {
					m.log.Warn("ignoring unusable stored certificate", "domain", name, "error", err)
				} else if cert != nil {
					d.cert, d.next = cert, renewAt(cert)
				}
			}
		}
		d.adopt(m.files)
		m.domains[name] = d
		if m.started && !m.closed {
			m.maintainLocked(d)
		}
	}
	return nil
}

func (m *Manager) inherit(name string) *domain {
	if m.previous == nil || m.previous.store.dir != m.store.dir {
		return nil
	}
	return m.previous.managed(name)
}

// Start closes Config.Previous and then, in the background, obtains missing
// certificates and renews old ones until Close is called. Calling it again, or
// after Close, does nothing.
func (m *Manager) Start() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started || m.closed {
		return
	}
	m.started = true
	if m.previous != nil {
		m.previous.Close()
		m.previous = nil // or every reload would keep all earlier managers alive
	}
	for _, d := range m.domains {
		m.maintainLocked(d)
	}
}

// Close stops the background work and waits for it to end. Certificates already
// loaded can still be served. It does not affect Config.Previous, so a manager
// that was never started can be discarded. Close may be called more than once.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	for _, cancel := range m.cancels {
		cancel()
	}
	m.mu.Unlock()
	m.wg.Wait()
}

func (m *Manager) maintainLocked(d *domain) {
	ctx, cancel := context.WithCancel(context.Background())
	m.cancels[d.name] = cancel
	m.wg.Go(func() {
		defer cancel()
		m.maintain(ctx, d)
	})
}

// maintain keeps one domain's certificate fresh until ctx is done.
func (m *Manager) maintain(ctx context.Context, d *domain) {
	for ctx.Err() == nil {
		m.refresh(d)
		if m.fileOnly[d.name] {
			m.warnIfDue(d)
			select {
			case <-ctx.Done():
			case <-time.After(maxSleep):
			}
			continue
		}
		d.mu.RLock()
		next, attempt := d.next, d.failures
		d.mu.RUnlock()

		if wait := time.Until(next); wait > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(min(wait, maxSleep)):
			}
			continue
		}

		select {
		case <-ctx.Done():
			return
		case m.slots <- struct{}{}:
		}
		cert, err := m.issueChecked(ctx, d.name, attempt)
		<-m.slots

		if err != nil {
			if ctx.Err() != nil {
				return // shutting down or domain removed, not a failure
			}
			next := time.Now().Add(retryDelay(attempt, err))
			d.mu.Lock()
			d.failures++
			d.lastErr = err
			d.next = next
			d.mu.Unlock()
			m.log.Error("could not obtain certificate", "domain", d.name, "error", err, "next_attempt", next)
			continue
		}

		if err := m.store.saveCert(d.name, cert); err != nil {
			// Still good to serve; the cost is a new certificate after restart.
			m.log.Error("could not store certificate", "domain", d.name, "error", err)
		}
		d.mu.Lock()
		d.cert, d.next, d.failures, d.lastErr = cert, renewAt(cert), 0, nil
		d.mu.Unlock()
		m.log.Info("obtained certificate", "domain", d.name, "expires", cert.Leaf.NotAfter, "renew_at", renewAt(cert))
	}
}

func (m *Manager) issueChecked(ctx context.Context, name string, attempt int) (*tls.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, issueTimeout)
	defer cancel()
	cert, err := m.issue(ctx, name, attempt)
	if err != nil {
		return nil, err
	}
	if err := cert.Leaf.VerifyHostname(name); err != nil {
		return nil, fmt.Errorf("authority returned the wrong certificate: %w", err)
	}
	if !time.Now().Before(renewAt(cert)) {
		// Without this check a clock that is far ahead makes us order
		// certificates in a tight loop.
		return nil, fmt.Errorf("new certificate is already due for renewal (expires %s); is the system clock right?", cert.Leaf.NotAfter)
	}
	return cert, nil
}

// renewAt is when a third of the certificate's lifetime remains. Expressing it
// as a share keeps it right as authorities shorten lifetimes.
func renewAt(cert *tls.Certificate) time.Time {
	lifetime := cert.Leaf.NotAfter.Sub(cert.Leaf.NotBefore)
	return cert.Leaf.NotAfter.Add(-lifetime / 3)
}

// retryDelay spaces attempts so that a misconfigured domain stays within Let's
// Encrypt's limit of five failed validations per hour.
func retryDelay(attempt int, err error) time.Duration {
	steps := [...]time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour}
	delay := steps[min(attempt, len(steps)-1)]
	if asked, ok := retryAfter(err); ok {
		delay = max(delay, asked)
	}
	return delay
}

// TLSConfig returns a configuration for the HTTPS listener.
func (m *Manager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: m.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1", acme.ALPNProto},
	}
}

// GetCertificate implements tls.Config.GetCertificate. It is exported for
// callers that build their own tls.Config, which must then also list
// acme.ALPNProto in NextProtos.
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
	if len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acme.ALPNProto {
		if cert := m.challenges.cert(name); cert != nil {
			return cert, nil
		}
		return nil, fmt.Errorf("autotls: no pending challenge for %q", name)
	}
	d := m.lookup(name)
	if d == nil {
		return nil, fmt.Errorf("autotls: %q is not a managed domain", name)
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.cert == nil {
		return nil, fmt.Errorf("autotls: no certificate for %q yet", name)
	}
	return d.cert, nil
}

// managed returns the domain with exactly this name, which can be a wildcard.
func (m *Manager) managed(name string) *domain {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.domains[name]
}

// lookup returns the domain that a host belongs to. An exact name wins over a
// wildcard.
func (m *Manager) lookup(host string) *domain {
	if d := m.managed(host); d != nil {
		return d
	}
	if _, parent, found := strings.Cut(host, "."); found {
		return m.managed("*." + parent)
	}
	return nil
}

// Status describes one managed domain, for the admin API and logs.
type Status struct {
	Domain string
	// NotAfter is when the current certificate expires; zero if there is none.
	NotAfter time.Time
	// NextAttempt is when the authority is contacted next, to renew or to retry.
	// A time in the past means as soon as possible.
	NextAttempt time.Time
	// Failures counts failed attempts since the last success, and LastError
	// describes the latest of them.
	Failures  int
	LastError string
}

// Status returns the state of every managed domain, sorted by name.
func (m *Manager) Status() []Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Status
	for _, name := range slices.Sorted(maps.Keys(m.domains)) {
		d := m.domains[name]
		d.mu.RLock()
		s := Status{Domain: name, NextAttempt: d.next, Failures: d.failures}
		if d.cert != nil {
			s.NotAfter = d.cert.Leaf.NotAfter
		}
		if d.lastErr != nil {
			s.LastError = d.lastErr.Error()
		}
		d.mu.RUnlock()
		out = append(out, s)
	}
	return out
}

// HTTPHandler returns the handler for the plain HTTP listener. It answers the
// authority's challenges and redirects managed domains to HTTPS. Requests for
// other hosts go to other, or get 404 if other is nil.
func (m *Manager) HTTPHandler(other http.Handler) http.Handler {
	if other == nil {
		other = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token, ok := strings.CutPrefix(r.URL.Path, "/.well-known/acme-challenge/"); ok {
			if response := m.challenges.response(token); response != "" {
				w.Header().Set("Content-Type", "text/plain")
				fmt.Fprint(w, response)
				return
			}
		}
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if m.lookup(host) == nil {
			other.ServeHTTP(w, r)
			return
		}
		if m.httpsPort != 443 {
			host = fmt.Sprintf("%s:%d", host, m.httpsPort)
		}
		uri := r.URL.RequestURI()
		if !strings.HasPrefix(uri, "/") { // "OPTIONS *"
			uri = "/"
		}
		// 308 rather than 301, so that a POST stays a POST.
		http.Redirect(w, r, "https://"+host+uri, http.StatusPermanentRedirect)
	})
}

func normalize(name string) (string, error) {
	if strings.Contains(name, "*") {
		return "", fmt.Errorf("domain %q: wildcard certificates are not supported", name)
	}
	if net.ParseIP(name) != nil {
		return "", fmt.Errorf("domain %q: certificates for IP addresses are not supported", name)
	}
	ascii, err := idna.Lookup.ToASCII(strings.TrimSuffix(name, "."))
	if err != nil {
		return "", fmt.Errorf("domain %q: %w", name, err)
	}
	// The name becomes a file name, so be strict beyond what idna checks.
	if ascii == "" || len(ascii) > 253 || strings.HasPrefix(ascii, ".") || strings.Contains(ascii, "..") ||
		strings.Trim(ascii, "abcdefghijklmnopqrstuvwxyz0123456789-.") != "" {
		return "", fmt.Errorf("domain %q is not a valid host name", name)
	}
	return ascii, nil
}
