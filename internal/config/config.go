// Package config reads and validates the WAF's configuration file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/clbi/SelfImprovingWAF/internal/adminapi"
)

// Config is the whole configuration file.
type Config struct {
	Listen Listen `yaml:"listen"`
	// TrustedProxies are the proxies in front of the WAF, whose X-Forwarded-For
	// and X-Forwarded-Proto headers are believed. The default is none.
	TrustedProxies []Network `yaml:"trusted_proxies"`

	Limits Limits `yaml:"limits"`

	TLS   TLS   `yaml:"tls"`
	Admin Admin `yaml:"admin"`
	Log   Log   `yaml:"log"`
	// Syslog sends events to a log server.
	Syslog Syslog `yaml:"syslog"`
	// RuleInterval is how often rules are compared with the map. The default is
	// a minute.
	RuleInterval time.Duration `yaml:"rule_interval"`
	// DataDir holds everything the WAF needs to remember. It must survive
	// restarts. The default is /data. Changing it needs a restart.
	DataDir string `yaml:"data_dir"`
	Apps    []App  `yaml:"apps"`
}

// Listen holds the addresses the WAF accepts traffic on.
type Listen struct {
	// HTTP is a host:port address. The default is ":80".
	HTTP string `yaml:"http"`
	// HTTPS is a host:port address, only used when an app has HTTPS. The
	// default is ":443".
	HTTPS string `yaml:"https"`
}

// Log controls what is logged and how.
type Log struct {
	// Level is debug, info, warn or error. The default is info.
	Level string `yaml:"level"`
	// Format is json or text. The default is json.
	Format string `yaml:"format"`
}

// App is one protected application. Each app has its own domains, and will have
// its own map and rules.
type App struct {
	// Name identifies the app in logs and stored data.
	Name string `yaml:"name"`
	// Domains are the host names that belong to the app. "*.example.com"
	// matches exactly one label in place of the star.
	Domains []string `yaml:"domains"`
	// HTTPS decides whether the app gets certificates and sends plain HTTP to
	// HTTPS. When it is left out, that happens for every domain that can get a
	// certificate, and the rest stay on plain HTTP.
	HTTPS *bool `yaml:"https"`
	// Upstreams are the application's servers. An app has either upstreams or
	// static files.
	Upstreams []Upstream `yaml:"upstreams"`
	// UpstreamTLS says how to recognize upstreams that speak HTTPS.
	UpstreamTLS UpstreamTLS `yaml:"upstream_tls"`
	// ConnectFrom, when set, is where connections to the app may come from. A
	// proxy in front of the WAF is judged by its own address.
	ConnectFrom []Network `yaml:"connect_from"`
	// LoadBalancing controls how requests are spread over the upstreams.
	LoadBalancing LoadBalancing `yaml:"load_balancing"`
	// Static serves files from a directory instead of using upstreams.
	Static *Static `yaml:"static"`
	// Compress turns on gzip compression of responses.
	Compress bool `yaml:"compress"`
	// Redirects are tried in order, and the first match wins.
	Redirects []Redirect `yaml:"redirects"`
	// Headers are changed on the way to the app and back.
	Headers Headers `yaml:"headers"`
	// Protection controls the blocking of known attacks.
	Protection Protection `yaml:"protection"`
	// Learning controls how the app's map is learned from traffic.
	Learning Learning `yaml:"learning"`
	// Rules controls the rules that are made from the map.
	Rules Rules `yaml:"rules"`
	// Scan controls the scanner, which is on unless it is turned off.
	Scan Scan `yaml:"scan"`
}

// Load reads and validates the file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes a configuration, fills in defaults and validates it. Unknown
// fields are errors, so that a misspelled setting is never silently ignored.
func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the configuration is empty")
		}
		return nil, err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("the configuration must be a single YAML document")
	}
	cfg.normalize()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) normalize() {
	if c.Listen.HTTP == "" {
		c.Listen.HTTP = ":80"
	}
	if c.Listen.HTTPS == "" {
		c.Listen.HTTPS = ":443"
	}
	if c.Admin.Listen == "" {
		c.Admin.Listen = adminapi.DefaultListen
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.Log.Format == "" {
		c.Log.Format = "json"
	}
	if c.Limits.PerVisitor == 0 {
		c.Limits.PerVisitor = defaultVisitorLimit
	}
	if c.Syslog.AppName == "" {
		c.Syslog.AppName = "waf"
	}
	if c.DataDir == "" {
		c.DataDir = "/data"
	}
	for i := range c.Admin.Clients {
		if c.Admin.Clients[i].Access == "" {
			c.Admin.Clients[i].Access = adminapi.AccessRead
		}
	}
	for _, app := range c.Apps {
		for i, d := range app.Domains {
			app.Domains[i] = strings.TrimSuffix(strings.ToLower(d), ".")
		}
	}
}

// validate reports every problem at once, so that a file can be fixed in one go.
func (c *Config) validate() error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if !validAddress(c.Listen.HTTP) {
		fail("listen.http: %q is not a host:port address", c.Listen.HTTP)
	}
	if !validAddress(c.Listen.HTTPS) {
		fail("listen.https: %q is not a host:port address", c.Listen.HTTPS)
	}
	if c.Listen.HTTP == c.Listen.HTTPS {
		fail("listen: http and https need different addresses")
	}
	for _, err := range c.validateTrustedProxies() {
		fail("%w", err)
	}
	for _, err := range c.validateAdmin() {
		fail("%w", err)
	}
	for _, err := range c.validateSyslog() {
		fail("%w", err)
	}
	if u := c.TLS.DirectoryURL; u != "" && !strings.HasPrefix(u, "https://") {
		fail("tls.directory_url: %q is not an https address", u)
	}
	if err := c.TLS.loadFiles(); err != nil {
		fail("tls.certificate_dir: %w", err)
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		fail("log.level: %q is not debug, info, warn or error", c.Log.Level)
	}
	switch c.Log.Format {
	case "json", "text":
	default:
		fail("log.format: %q is not json or text", c.Log.Format)
	}
	if len(c.Apps) == 0 {
		fail("apps: at least one app is needed")
	}

	if c.RuleInterval < 0 {
		fail("rule_interval cannot be negative")
	}

	names := map[string]bool{}
	owners := map[string]string{}
	for i, app := range c.Apps {
		where := fmt.Sprintf("apps[%d]", i)
		if !validName(app.Name) {
			fail("%s.name: %q must be 1-63 lowercase letters, digits or hyphens, starting with a letter or digit", where, app.Name)
		} else {
			where = "app " + app.Name
			if names[app.Name] {
				fail("%s: the name is used more than once", where)
			}
			names[app.Name] = true
		}
		if len(app.Domains) == 0 {
			fail("%s: at least one domain is needed", where)
		}
		for _, err := range app.validateHandling() {
			fail("%s: %w", where, err)
		}
		for _, d := range app.Domains {
			if !validDomain(d) {
				fail("%s: %q is not a valid domain (leave out scheme and port, and write international names in their xn-- form)", where, d)
				continue
			}
			if _, taken := owners[d]; taken {
				fail("%s: domain %q is used more than once", where, d)
			}
			owners[d] = app.Name
			if app.HTTPS != nil && *app.HTTPS && !canHaveCertificate(d) && !c.TLS.hasFileFor(d) {
				fail("%s: https is on, but %q cannot get a certificate automatically and has none in tls.certificate_dir (leave https out to serve it over plain HTTP)", where, d)
			}
		}
	}
	return errors.Join(errs...)
}

// validName keeps names safe to use as directory names.
func validName(s string) bool {
	return validLabel(s) && !strings.Contains(s, "_") && s == strings.ToLower(s)
}

func validLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func validDomain(d string) bool {
	if _, err := netip.ParseAddr(d); err == nil {
		return true
	}
	if len(d) > 253 {
		return false
	}
	for label := range strings.SplitSeq(strings.TrimPrefix(d, "*."), ".") {
		if !validLabel(label) {
			return false
		}
	}
	return true
}

func validAddress(a string) bool {
	_, port, err := net.SplitHostPort(a)
	if err != nil {
		return false
	}
	_, err = strconv.ParseUint(port, 10, 16)
	return err == nil
}
