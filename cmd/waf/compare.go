package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/config"
)

// ownHeaders differ between two proxies, or two answers, without it meaning
// anything for visitors. The content type is compared on its own.
var ownHeaders = []string{"Age", "Alt-Svc", "Connection", "Content-Encoding", "Content-Length", "Content-Type", "Date", "Etag",
	"Keep-Alive", "Server", "Transfer-Encoding", "Vary", "Via"}

// compare asks two proxies for the same pages, and reports where the answers
// differ. Nothing needs to point at the new one yet.
func compare(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("waf compare", flag.ContinueOnError)
	path := flags.String("config", defaultConfig, "path of the configuration file, which names the domains")
	before := flags.String("old", "", "IP address of the proxy in use")
	after := flags.String("new", "", "IP address of the WAF")
	var hosts []string
	paths := []string{"/"}
	flags.Func("host", "also compare this host, such as one that a wildcard covers (can be repeated)", func(s string) error {
		hosts = append(hosts, s)
		return nil
	})
	flags.Func("path", "also compare this path on every host (can be repeated)", func(s string) error {
		if !strings.HasPrefix(s, "/") {
			return errors.New("must start with /")
		}
		paths = append(paths, s)
		return nil
	})
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: waf compare -old IP -new IP [flags]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	for name, ip := range map[string]string{"-old": *before, "-new": *after} {
		if _, err := netip.ParseAddr(ip); err != nil {
			return fmt.Errorf("%s must be an IP address", name)
		}
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	for _, app := range cfg.Apps {
		for _, d := range app.Domains {
			if strings.HasPrefix(d, "*.") {
				fmt.Fprintf(out, "SKIP  %s: name a host with -host to compare it\n", d)
				continue
			}
			hosts = append(hosts, d)
		}
	}
	c := comparison{before: onPorts(*before), after: onPorts(*after), paths: paths}
	return c.run(hosts, out)
}

// side is where one of the proxies listens.
type side struct{ http, https string }

func onPorts(ip string) side {
	return side{http: net.JoinHostPort(ip, "80"), https: net.JoinHostPort(ip, "443")}
}

type comparison struct {
	before, after side
	paths         []string
	roots         *x509.CertPool // nil for the system's
}

func (c comparison) run(hosts []string, out io.Writer) error {
	different := 0
	for _, host := range hosts {
		var lines []string
		answered := false
		var expires time.Time
		for _, path := range c.paths {
			for _, scheme := range []string{"https", "http"} {
				before := c.ask(c.before, scheme, host, path)
				after := c.ask(c.after, scheme, host, path)
				answered = answered || after.err == nil
				if !after.expires.IsZero() {
					expires = after.expires
				}
				for _, d := range before.differences(after) {
					lines = append(lines, fmt.Sprintf("%s://%s%s: %s", scheme, host, path, d))
				}
			}
		}
		if !answered && len(lines) == 0 {
			lines = append(lines, "neither of them answers")
		}
		note := ""
		if !expires.IsZero() {
			note = ", certificate until " + expires.Format(time.DateOnly)
		}
		if len(lines) == 0 {
			fmt.Fprintf(out, "OK    %s%s\n", host, note)
			continue
		}
		different++
		fmt.Fprintf(out, "DIFF  %s%s\n", host, note)
		for _, l := range lines {
			fmt.Fprintf(out, "      %s\n", l)
		}
	}
	if different > 0 {
		return fmt.Errorf("%d of %d hosts differ", different, len(hosts))
	}
	return nil
}

// answer is what a visitor would notice about a response.
type answer struct {
	err      error
	status   int
	location string
	kind     string // content type
	headers  []string
	expires  time.Time // of the certificate
}

func (c comparison) ask(s side, scheme, host, path string) answer {
	addr := s.http
	if scheme == "https" {
		addr = s.https
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
		},
		TLSClientConfig:   &tls.Config{RootCAs: c.roots},
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
	}
	req, err := http.NewRequest(http.MethodGet, scheme+"://"+host+path, nil)
	if err != nil {
		return answer{err: err}
	}
	req.Header.Set("User-Agent", "SelfImprovingWAF-compare")
	req.Header.Set("Accept", "*/*")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// Not a client, so that redirects are compared instead of followed.
	resp, err := transport.RoundTrip(req.WithContext(ctx))
	if err != nil {
		return answer{err: err}
	}
	resp.Body.Close()
	kind, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	a := answer{status: resp.StatusCode, location: resp.Header.Get("Location"), kind: strings.TrimSpace(kind)}
	for _, name := range slices.Sorted(maps.Keys(resp.Header)) {
		if !slices.Contains(ownHeaders, name) {
			a.headers = append(a.headers, name)
		}
	}
	if resp.TLS != nil {
		a.expires = resp.TLS.PeerCertificates[0].NotAfter
	}
	return a
}

func (a answer) differences(b answer) []string {
	if a.err != nil && b.err != nil {
		return nil
	}
	if a.err != nil || b.err != nil {
		return []string{fmt.Sprintf("%s before, %s now", a.outcome(), b.outcome())}
	}
	var out []string
	differs := func(what, before, after string) {
		if before != after {
			out = append(out, fmt.Sprintf("%s %s before, %s now", what, cmp.Or(before, "missing"), cmp.Or(after, "missing")))
		}
	}
	differs("status", fmt.Sprint(a.status), fmt.Sprint(b.status))
	differs("redirect", a.location, b.location)
	if a.location == "" || b.location == "" {
		differs("content type", a.kind, b.kind) // nobody reads the body of a redirect
	}
	missing := func(from, in []string) string {
		return strings.Join(slices.DeleteFunc(slices.Clone(from), func(h string) bool { return slices.Contains(in, h) }), ", ")
	}
	if names := missing(a.headers, b.headers); names != "" {
		out = append(out, "headers no longer sent: "+names)
	}
	if names := missing(b.headers, a.headers); names != "" {
		out = append(out, "new headers: "+names)
	}
	return out
}

func (a answer) outcome() string {
	if a.err != nil {
		return fmt.Sprintf("no answer (%v)", a.err)
	}
	return fmt.Sprintf("status %d", a.status)
}
