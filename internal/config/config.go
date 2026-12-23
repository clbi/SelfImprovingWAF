// Package config reads and validates the WAF's configuration file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Config is the whole configuration file.
type Config struct {
	Listen Listen `yaml:"listen"`
	Log    Log    `yaml:"log"`
	Apps   []App  `yaml:"apps"`
}

// Listen holds the addresses the WAF accepts traffic on.
type Listen struct {
	// HTTP is a host:port address. The default is ":80".
	HTTP string `yaml:"http"`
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
	// Upstreams are the base URLs of the application's servers.
	Upstreams []Upstream `yaml:"upstreams"`
}

// Upstream is the base URL of an application server, such as http://shop:3000.
type Upstream struct {
	*url.URL
}

// UnmarshalYAML parses the URL.
func (u *Upstream) UnmarshalYAML(node *yaml.Node) error {
	var s string
	if err := node.Decode(&s); err != nil {
		return err
	}
	parsed, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("line %d: upstream is not a valid URL", node.Line)
	}
	u.URL = parsed
	return nil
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
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.Log.Format == "" {
		c.Log.Format = "json"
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
		for _, d := range app.Domains {
			if !validDomain(d) {
				fail("%s: %q is not a valid domain (leave out scheme and port, and write international names in their xn-- form)", where, d)
				continue
			}
			if _, taken := owners[d]; taken {
				fail("%s: domain %q is used more than once", where, d)
			}
			owners[d] = app.Name
		}
		if len(app.Upstreams) != 1 {
			fail("%s: exactly one upstream is needed", where)
		}
		for _, u := range app.Upstreams {
			if !validUpstream(u.URL) {
				fail("%s: an upstream must look like http://host:port, with no path, query or credentials", where)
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

func validUpstream(u *url.URL) bool {
	return u != nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" &&
		(u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.Fragment == "" && u.User == nil
}
