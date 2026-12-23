package upstream

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
)

// TLS says how to recognize upstreams that speak HTTPS. The zero value expects
// a publicly trusted certificate for the host in the URL.
type TLS struct {
	// CA is the PEM certificate of a private authority. When it is set, no
	// other authority is trusted.
	CA []byte
	// ServerName is the name to expect in the certificate, and to ask for,
	// instead of the host in the URL.
	ServerName string
}

// ClientConfig returns the settings for a transport.
func (t TLS) ClientConfig() (*tls.Config, error) {
	cfg := &tls.Config{ServerName: t.ServerName}
	if len(t.CA) > 0 {
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(t.CA) {
			return nil, errors.New("upstream: the certificate authority's file has no certificates")
		}
	}
	return cfg, nil
}
