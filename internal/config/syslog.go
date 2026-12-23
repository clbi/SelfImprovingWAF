package config

import (
	"errors"
	"fmt"
	"net"

	"github.com/clbi/SelfImprovingWAF/internal/syslog"
)

// Syslog sends events to a log server over TLS.
type Syslog struct {
	// Address is a host:port address. Leaving it out sends nothing.
	Address string `yaml:"address"`
	// AppName is the name in each message. The default is waf.
	AppName string `yaml:"app_name"`
	// CA is a PEM file with the authority that the server's certificate comes
	// from. The default is the public authorities.
	CA string `yaml:"ca"`
	// Cert and Key are PEM files that identify the WAF to the server.
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// SenderConfig returns the settings, and false if nothing should be sent.
func (s Syslog) SenderConfig() (syslog.Config, bool) {
	return syslog.Config{Address: s.Address, AppName: s.AppName, CAFile: s.CA, CertFile: s.Cert, KeyFile: s.Key}, s.Address != ""
}

func (c *Config) validateSyslog() []error {
	var errs []error
	s := c.Syslog
	if s.Address == "" {
		if s != (Syslog{AppName: s.AppName}) {
			errs = append(errs, errors.New("syslog.address: an address is needed"))
		}
		return errs
	}
	if host, _, _ := net.SplitHostPort(s.Address); host == "" || !validAddress(s.Address) {
		errs = append(errs, fmt.Errorf("syslog.address: %q is not a host:port address", s.Address))
	}
	if len(s.AppName) > 48 || !validLabel(s.AppName) {
		errs = append(errs, fmt.Errorf("syslog.app_name: %q must be 1-48 letters, digits, hyphens or underscores", s.AppName))
	}
	if (s.Cert == "") != (s.Key == "") {
		errs = append(errs, errors.New("syslog: cert and key belong together"))
	}
	return errs
}
