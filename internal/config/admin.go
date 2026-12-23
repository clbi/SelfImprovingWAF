package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/clbi/SelfImprovingWAF/internal/adminapi"
)

// Admin controls the admin API.
type Admin struct {
	// Enabled turns the API off when it is false. The default is true.
	Enabled *bool `yaml:"enabled"`
	// Listen is a host:port address. The default is only reachable locally,
	// and any other address needs a token.
	Listen string `yaml:"listen"`
	// AllowedHosts are extra names that clients may use for the API.
	AllowedHosts []string `yaml:"allowed_hosts"`
	// Token is required from clients when it is set.
	Token Secret `yaml:"token"`
}

// IsEnabled reports whether the admin API should run.
func (a Admin) IsEnabled() bool { return a.Enabled == nil || *a.Enabled }

// APIConfig reads the token and returns the API's settings.
func (a Admin) APIConfig() (adminapi.Config, error) {
	cfg := adminapi.Config{Listen: a.Listen, AllowedHosts: a.AllowedHosts}
	if !a.Token.IsZero() {
		token, err := a.Token.Resolve()
		if err != nil {
			return adminapi.Config{}, fmt.Errorf("admin.token: %w", err)
		}
		cfg.Token = token
	}
	return cfg, nil
}

func (c *Config) validateAdmin() []error {
	if !c.Admin.IsEnabled() {
		return nil
	}
	var errs []error
	if !validAddress(c.Admin.Listen) {
		errs = append(errs, fmt.Errorf("admin.listen: %q is not a host:port address", c.Admin.Listen))
	}
	if c.Admin.Listen == c.Listen.HTTP || c.Admin.Listen == c.Listen.HTTPS {
		errs = append(errs, errors.New("admin.listen: the admin API needs an address of its own"))
	}
	// The API refuses this too, but here it is found by a check of the file.
	host, _, _ := net.SplitHostPort(c.Admin.Listen)
	ip, err := netip.ParseAddr(host)
	if local := host == "localhost" || err == nil && ip.IsLoopback(); !local && c.Admin.Token.IsZero() {
		errs = append(errs, errors.New("admin.token: a token is needed when the admin API is reachable from outside"))
	}
	return errs
}
