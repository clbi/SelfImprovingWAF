package config

import (
	"crypto/tls"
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
	// Token gives full access. When it or a client is set, a token is always
	// required.
	Token Secret `yaml:"token"`
	// Clients are other systems that use the API, with a token each.
	Clients []AdminClient `yaml:"clients"`
	// TLS makes the API answer over HTTPS only.
	TLS *AdminTLS `yaml:"tls"`
}

// AdminClient is a system that may use the admin API.
type AdminClient struct {
	Name  string `yaml:"name"`
	Token Secret `yaml:"token"`
	// Access is read, operate or full. The default is read.
	Access adminapi.Access `yaml:"access"`
}

// AdminTLS names the PEM files of the admin API's certificate. They are read
// again on every reload.
type AdminTLS struct {
	Cert string `yaml:"cert"` // with any intermediate certificates after it
	Key  string `yaml:"key"`
}

// Certificate reads the files.
func (t AdminTLS) Certificate() (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(t.Cert, t.Key)
	if err != nil {
		return nil, fmt.Errorf("admin.tls: %w", err)
	}
	return &cert, nil
}

// IsEnabled reports whether the admin API should run.
func (a Admin) IsEnabled() bool { return a.Enabled == nil || *a.Enabled }

// IsLocal reports whether the API can only be reached from the same machine.
func (a Admin) IsLocal() bool {
	host, _, _ := net.SplitHostPort(a.Listen)
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && ip.IsLoopback()
}

// APIConfig reads the tokens and returns the API's settings.
func (a Admin) APIConfig() (adminapi.Config, error) {
	cfg := adminapi.Config{Listen: a.Listen, AllowedHosts: a.AllowedHosts}
	if !a.Token.IsZero() {
		token, err := a.Token.Resolve()
		if err != nil {
			return adminapi.Config{}, fmt.Errorf("admin.token: %w", err)
		}
		cfg.Token = token
	}
	for _, c := range a.Clients {
		token, err := c.Token.Resolve()
		if err != nil {
			return adminapi.Config{}, fmt.Errorf("admin.clients: %s: %w", c.Name, err)
		}
		cfg.Clients = append(cfg.Clients, adminapi.Client{Name: c.Name, Token: token, Access: c.Access})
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
	if !c.Admin.IsLocal() && c.Admin.Token.IsZero() && len(c.Admin.Clients) == 0 {
		errs = append(errs, errors.New("admin.token: a token is needed when the admin API is reachable from outside"))
	}
	seen := map[string]bool{adminapi.OwnerName: true, adminapi.LocalName: true}
	for i, client := range c.Admin.Clients {
		where := fmt.Sprintf("admin.clients[%d]", i)
		if !validName(client.Name) {
			errs = append(errs, fmt.Errorf("%s.name: %q must be 1-63 lowercase letters, digits or hyphens, starting with a letter or digit", where, client.Name))
		}
		if seen[client.Name] {
			errs = append(errs, fmt.Errorf("%s.name: %q is already taken", where, client.Name))
		}
		seen[client.Name] = true
		if client.Token.IsZero() {
			errs = append(errs, fmt.Errorf("%s.token: a token is needed", where))
		}
		if !client.Access.Valid() {
			errs = append(errs, fmt.Errorf("%s.access: %q is not read, operate or full", where, client.Access))
		}
	}
	if t := c.Admin.TLS; t != nil && (t.Cert == "" || t.Key == "") {
		errs = append(errs, errors.New("admin.tls: both cert and key are needed"))
	}
	return errs
}
