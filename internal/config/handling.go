package config

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/clbi/SelfImprovingWAF/internal/upstream"
	"github.com/clbi/SelfImprovingWAF/internal/web"
)

// Upstream is one of an app's servers. It is written as a URL, or as
// {url: URL, weight: N} to give it a different share of the traffic.
type Upstream struct {
	URL    string
	Weight int
}

// UnmarshalYAML accepts both forms.
func (u *Upstream) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		return node.Decode(&u.URL)
	}
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: an upstream must be a URL or {url: URL, weight: N}", node.Line)
	}
	// Decoding a node does not reject unknown fields, so that is done here.
	for i := 0; i < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		var err error
		switch key.Value {
		case "url":
			err = value.Decode(&u.URL)
		case "weight":
			err = value.Decode(&u.Weight)
		default:
			err = fmt.Errorf("line %d: field %s not found in upstream", key.Line, key.Value)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// LoadBalancing controls how requests are spread over upstreams.
type LoadBalancing struct {
	// Policy is round_robin (the default), least_conn, random or ip_hash.
	Policy string `yaml:"policy"`
	// HealthCheck, when set, takes upstreams that do not answer out of use.
	HealthCheck *HealthCheck `yaml:"health_check"`
}

// HealthCheck describes the regular probes of each upstream. Fields that are
// left out get the defaults of upstream.HealthCheck.
type HealthCheck struct {
	Path           string        `yaml:"path"`
	Host           string        `yaml:"host"`
	Interval       time.Duration `yaml:"interval"`
	Timeout        time.Duration `yaml:"timeout"`
	ExpectStatus   int           `yaml:"expect_status"`
	HealthyAfter   int           `yaml:"healthy_after"`
	UnhealthyAfter int           `yaml:"unhealthy_after"`
}

// Static describes a directory to serve.
type Static struct {
	Root         string   `yaml:"root"`
	Index        []string `yaml:"index"`
	Fallback     string   `yaml:"fallback"`
	ShowHidden   bool     `yaml:"show_hidden"`
	CacheControl string   `yaml:"cache_control"`
}

// Redirect sends matching requests to another address. See web.Redirect for
// the placeholders that To can use.
type Redirect struct {
	From   string `yaml:"from"`
	To     string `yaml:"to"`
	Status int    `yaml:"status"`
}

// Headers changes headers on the way to the app and back.
type Headers struct {
	Request  HeaderChanges `yaml:"request"`
	Response HeaderChanges `yaml:"response"`
}

// HeaderChanges are applied in the order remove, set, add.
type HeaderChanges struct {
	Remove []string          `yaml:"remove"`
	Set    map[string]string `yaml:"set"`
	Add    map[string]string `yaml:"add"`
}

// UpstreamTLS says how to recognize upstreams that speak HTTPS. Without it they
// need a publicly trusted certificate for the host in their URL.
type UpstreamTLS struct {
	// CAFile is the PEM certificate of a private authority, which is then the
	// only one that is trusted.
	CAFile string `yaml:"ca_file"`
	// ServerName is the name to expect in the certificate instead of the host
	// in the URL.
	ServerName string `yaml:"server_name"`
}

func (t UpstreamTLS) load() (upstream.TLS, error) {
	out := upstream.TLS{ServerName: t.ServerName}
	if t.CAFile != "" {
		var err error
		if out.CA, err = os.ReadFile(t.CAFile); err != nil {
			return out, fmt.Errorf("upstream_tls.ca_file: %w", err)
		}
	}
	return out, nil
}

// PoolConfig returns the settings for the app's upstreams.
func (a App) PoolConfig() (upstream.Config, error) {
	tls, err := a.UpstreamTLS.load()
	if err != nil {
		return upstream.Config{}, err
	}
	cfg := upstream.Config{Policy: upstream.Policy(a.LoadBalancing.Policy), TLS: tls}
	for _, u := range a.Upstreams {
		cfg.Upstreams = append(cfg.Upstreams, upstream.Upstream(u))
	}
	if h := a.LoadBalancing.HealthCheck; h != nil {
		check := upstream.HealthCheck(*h)
		cfg.HealthCheck = &check
	}
	return cfg, nil
}

// RedirectRules returns the app's redirects.
func (a App) RedirectRules() []web.Redirect {
	var rules []web.Redirect
	for _, r := range a.Redirects {
		rules = append(rules, web.Redirect{Path: r.From, To: r.To, Status: r.Status})
	}
	return rules
}

// HeadersConfig returns the app's header changes.
func (a App) HeadersConfig() web.HeadersConfig {
	return web.HeadersConfig{
		Request:  web.HeaderChanges(a.Headers.Request),
		Response: web.HeaderChanges(a.Headers.Response),
	}
}

// validateHandling checks everything that decides how requests are answered.
func (a App) validateHandling() []error {
	var errs []error
	switch {
	case (len(a.Upstreams) > 0) == (a.Static != nil):
		errs = append(errs, errors.New("exactly one of either upstreams or static is needed"))
	case a.Static != nil:
		if a.UpstreamTLS != (UpstreamTLS{}) {
			errs = append(errs, errors.New("upstream_tls needs upstreams"))
		}
		if a.LoadBalancing != (LoadBalancing{}) {
			errs = append(errs, errors.New("load_balancing needs upstreams"))
		}
		// Opening the directory is the only way to know that it can be served.
		static, err := web.NewStatic(web.StaticConfig(*a.Static))
		if err != nil {
			errs = append(errs, err)
		} else {
			static.Close()
		}
	default:
		pool, err := a.PoolConfig()
		if err == nil {
			err = pool.Validate()
		}
		if err != nil {
			errs = append(errs, err)
		}
		if a.UpstreamTLS != (UpstreamTLS{}) && !slices.ContainsFunc(a.Upstreams, func(u Upstream) bool { return strings.HasPrefix(strings.ToLower(u.URL), "https://") }) {
			errs = append(errs, errors.New("upstream_tls needs an upstream that starts with https://"))
		}
	}
	errs = append(errs, a.Scan.validate()...)
	if err := a.Protection.CoreRules().Validate(); err != nil {
		errs = append(errs, fmt.Errorf("protection: %w", err))
	}
	errs = append(errs, a.Learning.validate()...)
	errs = append(errs, a.Rules.validate()...)
	if _, err := web.NewRedirects(a.RedirectRules()); err != nil {
		errs = append(errs, err)
	}
	if _, err := web.NewHeaders(a.HeadersConfig()); err != nil {
		errs = append(errs, err)
	}
	return errs
}
