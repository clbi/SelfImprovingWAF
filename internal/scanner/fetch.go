package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

const (
	userAgent     = "SelfImprovingWAF-Scanner/1"
	maxRetryAfter = time.Minute
)

// client sends requests to a single application, one at a time.
type client struct {
	target Target
	cfg    Config
	base   *url.URL
	http   *http.Client
	next   time.Time // earliest time for the next request
}

func newClient(t Target) (*client, error) {
	if err := t.validate(); err != nil {
		return nil, err
	}
	u, _ := url.Parse(t.URL)
	if t.Host == "" {
		t.Host = u.Host
	}
	cfg := t.Config.withDefaults()
	transport := t.Transport
	if transport == nil {
		tlsConfig, err := t.TLS.ClientConfig()
		if err != nil {
			return nil, fmt.Errorf("scanner: app %q: %w", t.App, err)
		}
		transport = &http.Transport{ForceAttemptHTTP2: true, IdleConnTimeout: 30 * time.Second, TLSClientConfig: tlsConfig}
	}
	return &client{
		target: t,
		cfg:    cfg,
		base:   &url.URL{Scheme: u.Scheme, Host: u.Host},
		http: &http.Client{
			Transport: transport,
			Timeout:   cfg.Timeout,
			// Redirects are read as links, and so pass the same checks.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *client) close() {
	if c.target.Transport == nil {
		c.http.CloseIdleConnections()
	}
}

type response struct {
	path      string
	status    int
	header    http.Header
	mediaType string
	body      []byte
}

// unavailable reports whether the response says more about the state of the
// server than about the address.
func (r *response) unavailable() bool {
	switch r.status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// fetch requests p, which must be a path from localPath. It is the only place
// where the scanner sends anything.
func (c *client) fetch(ctx context.Context, p string) (*response, error) {
	ref, err := url.Parse(p)
	if err != nil {
		return nil, err
	}
	if ref.Host != "" || ref.Scheme != "" || !strings.HasPrefix(ref.Path, "/") {
		return nil, errors.New("scanner: not a local path")
	}
	if err := sleep(ctx, time.Until(c.next)); err != nil {
		return nil, err
	}
	u := *c.base
	u.Path, u.RawPath = ref.Path, ref.RawPath
	method := http.MethodGet
	if headOnly(p) {
		method = http.MethodHead
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Host = c.target.Host
	for name, values := range c.target.Header {
		req.Header[name] = values
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")

	defer func() {
		if t := time.Now().Add(c.cfg.RequestInterval); t.After(c.next) {
			c.next = t
		}
	}()
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.cfg.MaxBodyBytes))
	if err != nil {
		return nil, err
	}
	r := &response{path: p, status: resp.StatusCode, header: resp.Header, body: body}
	r.mediaType, _, _ = mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if r.unavailable() {
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			c.next = time.Now().Add(min(time.Duration(min(s, 3600))*time.Second, maxRetryAfter))
		}
	}
	return r, nil
}

// headOnly reports whether the content of p is of no use to the scanner.
func headOnly(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".js", ".mjs", ".css", ".map", ".svg":
		return false
	case ".kdb", ".kdbx", ".key", ".pem", ".ppk", ".pfx", ".p12", ".jks", ".keystore",
		".db", ".sqlite", ".mdb", ".dump", ".sql", ".sqlite3", ".tar", ".tgz", ".rar", ".7z", ".bak", ".iso", ".exe", ".dmg", ".apk",
		".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".csv":
		return true
	}
	return guessKind(p) == KindAsset || strings.HasSuffix(strings.ToLower(p), ".zip")
}

// localPath resolves a reference found on page from. It returns the escaped
// path without query, and the names of the query parameters. ok is false if the
// reference leads out of the application.
func (c *client) localPath(from, ref string) (p string, params []string, ok bool) {
	r, err := url.Parse(strings.TrimSpace(ref))
	if err != nil || r.Opaque != "" {
		return "", nil, false
	}
	f, err := url.Parse(from)
	if err != nil {
		return "", nil, false
	}
	u := c.base.ResolveReference(f).ResolveReference(r)
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", nil, false
	}
	if r.Host != "" && !strings.EqualFold(u.Host, c.base.Host) && !strings.EqualFold(u.Host, c.target.Host) {
		return "", nil, false
	}
	p = u.EscapedPath()
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || len(p) > 1024 {
		return "", nil, false
	}
	for name := range u.Query() {
		params = append(params, name)
	}
	return p, sortedSet(params), true
}

func (c *client) excluded(p string) bool {
	if u, err := url.PathUnescape(p); err == nil {
		p = path.Clean(u)
	}
	for _, x := range c.cfg.ExcludePaths {
		if x == "" {
			continue
		}
		x = strings.TrimSuffix(x, "/")
		if p == x || strings.HasPrefix(p, x+"/") {
			return true
		}
	}
	return false
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
