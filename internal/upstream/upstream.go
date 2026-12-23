// Package upstream spreads requests over several upstreams and keeps track of
// which of them are healthy.
//
// A Pool is an http.RoundTripper, so it plugs into httputil.ReverseProxy as its
// Transport. The proxy decides how the request looks and the pool decides where
// it goes:
//
//	pool, err := upstream.New(cfg)
//	proxy := &httputil.ReverseProxy{
//		Rewrite:   func(r *httputil.ProxyRequest) { r.SetXForwarded() },
//		Transport: pool,
//	}
//
// Rewrite does not need to call SetURL. The proxy's ErrorHandler should answer
// 503 when errors.Is(err, ErrNoUpstream) and 502 otherwise. Close the pool when
// its configuration is replaced; requests already in flight finish normally.
package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrNoUpstream means that every upstream is currently marked unhealthy by the
// health checks.
var ErrNoUpstream = errors.New("upstream: no healthy upstream")

// Policy selects how requests are spread over the upstreams.
type Policy string

const (
	RoundRobin Policy = "round_robin" // the default
	LeastConn  Policy = "least_conn"
	Random     Policy = "random"
	IPHash     Policy = "ip_hash" // the same client keeps the same upstream
)

// Config describes a pool of upstreams that all serve the same app.
type Config struct {
	Upstreams []Upstream
	Policy    Policy

	// Retries is how many other upstreams to try when one cannot be used.
	// Zero means every remaining upstream; a negative value turns retries off.
	Retries int

	// FailTimeout is how long an upstream is avoided after a failed connection.
	// Zero means 10 seconds; a negative value turns this off. If every
	// upstream is being avoided, they are used anyway.
	FailTimeout time.Duration

	// HealthCheck, when set, probes every upstream at regular intervals.
	HealthCheck *HealthCheck

	// ClientKey identifies the client for IPHash. The default is the IP
	// address in RemoteAddr.
	ClientKey func(*http.Request) string

	// TLS says how to recognize upstreams that speak HTTPS. It is not used
	// together with Transport.
	TLS TLS

	// Transport makes the actual requests. The default suits most upstreams.
	Transport http.RoundTripper
}

// Upstream is one server that runs the app.
type Upstream struct {
	URL    string // for example "http://app:8080"; a path is used as a prefix
	Weight int    // share of the traffic relative to the others; zero means 1
}

// HealthCheck configures the active probes.
type HealthCheck struct {
	Path           string        // default "/"
	Host           string        // Host header; default is the upstream's own
	Interval       time.Duration // default 10 seconds
	Timeout        time.Duration // default 5 seconds
	ExpectStatus   int           // zero accepts any 2xx or 3xx
	HealthyAfter   int           // passed probes in a row before use; default 1
	UnhealthyAfter int           // failed probes in a row before removal; default 2
}

// Status is a snapshot of one upstream, for logs and the admin API.
type Status struct {
	URL         string
	Healthy     bool // verdict of the health checks; true when there are none
	Avoided     bool // skipped for now after a failed connection
	InFlight    int64
	LastError   string // why the last probe failed; empty when it passed
	LastChecked time.Time
}

// Pool sends requests to healthy upstreams. It is safe for concurrent use.
type Pool struct {
	cfg       Config
	upstreams []*upstream
	transport http.RoundTripper
	ownsTrans *http.Transport // set when New created the transport

	mu sync.Mutex // guards upstream.current

	stop context.CancelFunc
	done sync.WaitGroup
}

type upstream struct {
	url          *url.URL
	weight       int
	current      int // smooth weighted round robin
	inFlight     atomic.Int64
	avoidedUntil atomic.Int64 // Unix nanoseconds

	mu          sync.Mutex // guards the fields below
	healthy     bool
	streak      int // probes in a row that disagree with healthy
	lastError   string
	lastChecked time.Time
}

// Validate reports whether New would accept the configuration.
func (c Config) Validate() error {
	_, err := c.build()
	return err
}

func (c Config) build() ([]*upstream, error) {
	if len(c.Upstreams) == 0 {
		return nil, errors.New("upstream: at least one upstream is required")
	}
	switch c.Policy {
	case "", RoundRobin, LeastConn, Random, IPHash:
	default:
		return nil, fmt.Errorf("upstream: unknown policy %q", c.Policy)
	}
	if h := c.HealthCheck; h != nil {
		if h.Path != "" && !strings.HasPrefix(h.Path, "/") {
			return nil, fmt.Errorf("upstream: health check path %q must start with /", h.Path)
		}
		if _, err := url.Parse(h.Path); err != nil {
			return nil, fmt.Errorf("upstream: health check path: %w", err)
		}
		if h.Interval < 0 || h.Timeout < 0 || h.HealthyAfter < 0 || h.UnhealthyAfter < 0 {
			return nil, errors.New("upstream: health check values cannot be negative")
		}
	}
	if _, err := c.TLS.ClientConfig(); err != nil {
		return nil, err
	}
	var out []*upstream
	seen := map[string]bool{}
	for _, b := range c.Upstreams {
		u, err := url.Parse(b.URL)
		if err != nil {
			return nil, fmt.Errorf("upstream: upstream: %w", err)
		}
		if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return nil, fmt.Errorf("upstream: upstream %q must be an http or https URL", u.Redacted())
		}
		if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("upstream: upstream %q can only have a host, port and path", u.Redacted())
		}
		if b.Weight < 0 {
			return nil, fmt.Errorf("upstream: upstream %q has a negative weight", b.URL)
		}
		if seen[u.String()] {
			return nil, fmt.Errorf("upstream: upstream %q is listed twice", b.URL)
		}
		seen[u.String()] = true
		out = append(out, &upstream{url: u, weight: max(b.Weight, 1), healthy: true})
	}
	return out, nil
}

// New validates the configuration and starts the health checks. Upstreams count
// as healthy until their first probe has finished.
func New(cfg Config) (*Pool, error) {
	upstreams, err := cfg.build()
	if err != nil {
		return nil, err
	}
	if cfg.FailTimeout == 0 {
		cfg.FailTimeout = 10 * time.Second
	}
	if cfg.ClientKey == nil {
		cfg.ClientKey = remoteIP
	}
	p := &Pool{cfg: cfg, upstreams: upstreams, transport: cfg.Transport}
	if p.transport == nil {
		tlsConfig, err := cfg.TLS.ClientConfig()
		if err != nil {
			return nil, err
		}
		p.ownsTrans = newTransport()
		p.ownsTrans.TLSClientConfig = tlsConfig
		p.transport = p.ownsTrans
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.stop = cancel
	if cfg.HealthCheck != nil {
		check := cfg.HealthCheck.withDefaults()
		for _, b := range upstreams {
			p.done.Go(func() { p.probeLoop(ctx, b, check) })
		}
	}
	return p, nil
}

func newTransport() *http.Transport {
	return &http.Transport{
		// No Proxy: upstreams are always reached directly, whatever
		// HTTP_PROXY says.
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   64,
		ForceAttemptHTTP2:     true,
		// Pass responses through as the upstream sent them.
		DisableCompression: true,
	}
}

// Close stops the health checks. Requests in flight are not interrupted.
func (p *Pool) Close() error {
	p.stop()
	p.done.Wait()
	if p.ownsTrans != nil {
		p.ownsTrans.CloseIdleConnections()
	}
	return nil
}

// Status describes every upstream, in configuration order.
func (p *Pool) Status() []Status {
	now := time.Now()
	out := make([]Status, len(p.upstreams))
	for i, b := range p.upstreams {
		b.mu.Lock()
		out[i] = Status{
			URL:         b.url.String(),
			Healthy:     b.healthy,
			Avoided:     b.avoided(now),
			InFlight:    b.inFlight.Load(),
			LastError:   b.lastError,
			LastChecked: b.lastChecked,
		}
		b.mu.Unlock()
	}
	return out
}

// RoundTrip sends the request to an upstream and moves on to another one when it
// is safe: always when no connection was made, and otherwise only for requests
// that have no body and that HTTP defines as safe to repeat.
func (p *Pool) RoundTrip(req *http.Request) (*http.Response, error) {
	attempts := len(p.upstreams)
	if p.cfg.Retries < 0 {
		attempts = 1
	} else if p.cfg.Retries > 0 {
		attempts = min(attempts, p.cfg.Retries+1)
	}

	hasBody := req.Body != nil && req.Body != http.NoBody
	tried := make(map[*upstream]bool, attempts)
	var lastErr error
	for range attempts {
		b := p.pick(req, tried)
		if b == nil {
			break
		}
		tried[b] = true

		out := b.request(req)
		var body *attemptBody
		if hasBody {
			body = &attemptBody{src: req.Body}
			out.Body = body
		}
		res, err := p.transport.RoundTrip(out)
		if err == nil {
			if body != nil {
				body.release()
			}
			res.Request = req
			trackBody(res, b)
			return res, nil
		}
		b.inFlight.Add(-1)
		lastErr = err

		if req.Context().Err() != nil {
			break // the client gave up, which says nothing about the upstream
		}
		notConnected := isDialError(err)
		// Only failed connections count against an upstream. Other errors can
		// be provoked by a client, who could then take upstreams out of use.
		if notConnected && p.cfg.FailTimeout > 0 {
			b.avoidedUntil.Store(time.Now().Add(p.cfg.FailTimeout).UnixNano())
		}
		if body != nil && body.wasRead() {
			break
		}
		if !notConnected && (hasBody || !repeatable(req.Method)) {
			break
		}
	}
	if req.Body != nil {
		req.Body.Close()
	}
	if lastErr == nil {
		lastErr = ErrNoUpstream
	}
	return nil, lastErr
}

// request returns a copy of req that is addressed to the upstream.
func (b *upstream) request(req *http.Request) *http.Request {
	out := req.Clone(req.Context())
	u := *req.URL
	u.Scheme, u.Host = b.url.Scheme, b.url.Host
	if prefix := strings.TrimSuffix(b.url.EscapedPath(), "/"); prefix != "" {
		escaped := prefix + "/" + strings.TrimPrefix(u.EscapedPath(), "/")
		u.Path = strings.TrimSuffix(b.url.Path, "/") + "/" + strings.TrimPrefix(u.Path, "/")
		u.RawPath = escaped
	}
	out.URL = &u
	return out
}

func (b *upstream) avoided(now time.Time) bool {
	return now.UnixNano() < b.avoidedUntil.Load()
}

func isDialError(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

func repeatable(method string) bool {
	switch method {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// attemptBody lends the request body to one attempt. A transport closes the
// body even when it never connected, so the close is held back until it is
// known that no other attempt needs the body.
type attemptBody struct {
	src io.ReadCloser

	mu       sync.Mutex
	read     bool
	closed   bool
	released bool
}

func (a *attemptBody) Read(p []byte) (int, error) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return 0, http.ErrBodyReadAfterClose
	}
	a.read = true
	a.mu.Unlock()
	return a.src.Read(p)
}

func (a *attemptBody) Close() error {
	a.mu.Lock()
	a.closed = true
	closeNow := a.released || a.read
	a.mu.Unlock()
	if closeNow {
		return a.src.Close()
	}
	return nil
}

func (a *attemptBody) wasRead() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.read
}

// release hands the body over to the attempt for good.
func (a *attemptBody) release() {
	a.mu.Lock()
	a.released = true
	closeNow := a.closed
	a.mu.Unlock()
	if closeNow {
		a.src.Close()
	}
}

// trackBody counts the request as in flight until its response is closed.
func trackBody(res *http.Response, b *upstream) {
	finish := sync.OnceFunc(func() { b.inFlight.Add(-1) })
	// ReverseProxy needs a writable body to relay upgraded connections such
	// as WebSockets.
	if rw, ok := res.Body.(io.ReadWriteCloser); ok {
		res.Body = &trackedConn{rw, finish}
		return
	}
	res.Body = &trackedBody{res.Body, finish}
}

type trackedBody struct {
	io.ReadCloser
	finish func()
}

func (t *trackedBody) Close() error {
	defer t.finish()
	return t.ReadCloser.Close()
}

type trackedConn struct {
	io.ReadWriteCloser
	finish func()
}

func (t *trackedConn) Close() error {
	defer t.finish()
	return t.ReadWriteCloser.Close()
}
