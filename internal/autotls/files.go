package autotls

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"time"
)

// LoadFiles reads every certificate in dir and the folders below it: a
// NAME.crt with the chain, next to a NAME.key with the private key. That is how
// Caddy stores its certificates. The usable ones are returned together with an
// error that describes the rest.
func LoadFiles(dir string) ([]*tls.Certificate, error) {
	var certs []*tls.Certificate
	var errs []error
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		base, isCert := strings.CutSuffix(path, ".crt")
		if entry.IsDir() || !isCert {
			return nil
		}
		cert, err := tls.LoadX509KeyPair(path, base+".key")
		if err != nil {
			errs = append(errs, fmt.Errorf("certificate %s: %w", path, err))
			return nil
		}
		certs = append(certs, &cert)
		return nil
	})
	return certs, errors.Join(append(errs, err)...)
}

// Covers reports whether cert is for name. A wildcard name needs a certificate
// for that same wildcard.
func Covers(cert *tls.Certificate, name string) bool {
	return cert.Leaf.VerifyHostname(name) == nil
}

// adopt takes over a certificate from files if it outlasts the one in use.
func (d *domain) adopt(files []*tls.Certificate) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, cert := range files {
		if Covers(cert, d.name) && (d.cert == nil || cert.Leaf.NotAfter.After(d.cert.Leaf.NotAfter)) {
			d.cert, d.next, d.failures, d.lastErr, d.warned = cert, renewAt(cert), 0, nil, false
		}
	}
}

// refresh looks for a renewed certificate in the certificate folder.
func (m *Manager) refresh(d *domain) {
	if m.certDir == "" {
		return
	}
	files, err := LoadFiles(m.certDir)
	if err != nil {
		m.log.Warn("some certificate files cannot be used", "error", err)
	}
	d.adopt(files)
}

// warnIfDue says once per certificate that nobody has renewed it.
func (m *Manager) warnIfDue(d *domain) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cert == nil || d.warned || time.Now().Before(renewAt(d.cert)) {
		return
	}
	d.warned = true
	m.log.Warn("the certificate file needs to be replaced with a renewed one", "domain", d.name, "expires", d.cert.Leaf.NotAfter)
}
