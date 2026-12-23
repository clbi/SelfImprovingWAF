package config

import (
	"crypto/tls"
	"net/netip"
	"slices"
	"strings"

	"github.com/clbi/SelfImprovingWAF/internal/autotls"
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
	// CertificateDir is a folder with certificates that were obtained in another
	// way, such as Caddy's. Each is a NAME.crt next to a NAME.key.
	CertificateDir string `yaml:"certificate_dir"`

	files []*tls.Certificate // what was in CertificateDir, set by loadFiles
}

// loadFiles reads the certificate folder.
func (t *TLS) loadFiles() (err error) {
	if t.CertificateDir != "" {
		t.files, err = autotls.LoadFiles(t.CertificateDir)
	}
	return err
}

// hasFileFor reports whether a certificate in the folder covers d. IP addresses
// are left out, since browsers do not say which one they are visiting.
func (t *TLS) hasFileFor(d string) bool {
	if _, err := netip.ParseAddr(d); err == nil || strings.Contains(d, "_") {
		return false
	}
	return slices.ContainsFunc(t.files, func(c *tls.Certificate) bool { return autotls.Covers(c, d) })
}

// HTTPSDomains returns the domains that are served over HTTPS: those that get
// certificates automatically, and those that only have one in the certificate
// folder.
func (c *Config) HTTPSDomains() (automatic, fromFiles []string) {
	for _, app := range c.Apps {
		if app.HTTPS != nil && !*app.HTTPS {
			continue
		}
		for _, d := range app.Domains {
			if canHaveCertificate(d) {
				automatic = append(automatic, d)
			} else if c.TLS.hasFileFor(d) {
				fromFiles = append(fromFiles, d)
			}
		}
	}
	return automatic, fromFiles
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
