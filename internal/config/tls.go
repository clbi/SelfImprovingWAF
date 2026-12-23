package config

import (
	"net/netip"
	"strings"
)

// TLS controls where certificates come from.
type TLS struct {
	// Email is an optional contact address given to the authority.
	Email string `yaml:"email"`
	// DirectoryURL is the authority's ACME directory. The default is Let's
	// Encrypt.
	DirectoryURL string `yaml:"directory_url"`
	// CAFile has extra roots to trust when talking to a private authority.
	CAFile string `yaml:"ca_file"`
}

// HTTPSDomains returns the domains that get certificates and are served over
// HTTPS.
func (c *Config) HTTPSDomains() []string {
	var domains []string
	for _, app := range c.Apps {
		if app.HTTPS != nil && !*app.HTTPS {
			continue
		}
		for _, d := range app.Domains {
			if canHaveCertificate(d) {
				domains = append(domains, d)
			}
		}
	}
	return domains
}

// canHaveCertificate reports whether a public authority could give d a
// certificate without access to its DNS. Names reserved for local use cannot.
func canHaveCertificate(d string) bool {
	if _, err := netip.ParseAddr(d); err == nil || strings.ContainsAny(d, "*_") {
		return false
	}
	_, tld, found := strings.Cut(d, ".")
	if !found {
		return false
	}
	tld = tld[strings.LastIndex(tld, ".")+1:]
	switch tld {
	case "localhost", "local", "internal", "test", "example", "invalid", "home", "lan", "arpa":
		return false
	}
	return true
}
