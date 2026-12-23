package config

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/scanner"
)

// Scan controls how the scanner explores an app. Fields that are left out get
// the defaults of scanner.Config.
type Scan struct {
	// Enabled turns the scanner off when it is false. The default is true.
	Enabled *bool `yaml:"enabled"`
	// Interval is the time between full scans.
	Interval time.Duration `yaml:"interval"`
	// CheckInterval is the time between looks for an updated app.
	CheckInterval time.Duration `yaml:"check_interval"`
	// RequestInterval is the shortest time between two requests.
	RequestInterval time.Duration `yaml:"request_interval"`
	// ConfirmDelay is the wait before a difference is looked at again.
	ConfirmDelay time.Duration `yaml:"confirm_delay"`
	// MaxRequests is the limit for one full scan.
	MaxRequests int `yaml:"max_requests"`
	// ExtraPaths are looked for in addition to the built-in list.
	ExtraPaths []string `yaml:"extra_paths"`
	// ExcludePaths are never requested, and neither is anything below them.
	ExcludePaths []string `yaml:"exclude_paths"`
}

func (s Scan) validate() []error {
	var errs []error
	for name, d := range map[string]time.Duration{
		"interval":         s.Interval,
		"check_interval":   s.CheckInterval,
		"request_interval": s.RequestInterval,
		"confirm_delay":    s.ConfirmDelay,
	} {
		if d < 0 {
			errs = append(errs, fmt.Errorf("scan.%s cannot be negative", name))
		}
	}
	if s.MaxRequests < 0 {
		errs = append(errs, fmt.Errorf("scan.max_requests cannot be negative"))
	}
	for name, paths := range map[string][]string{"extra_paths": s.ExtraPaths, "exclude_paths": s.ExcludePaths} {
		for _, p := range paths {
			if !strings.HasPrefix(p, "/") {
				errs = append(errs, fmt.Errorf("scan.%s: %q must start with /", name, p))
			}
		}
	}
	return errs
}

// ScanTarget returns how to scan the app, or false if it should not be scanned.
// The first upstream is scanned, since all of them serve the same app.
func (a App) ScanTarget() (target scanner.Target, wanted bool, err error) {
	if len(a.Upstreams) == 0 || a.Scan.Enabled != nil && !*a.Scan.Enabled {
		return scanner.Target{}, false, nil
	}
	tls, err := a.UpstreamTLS.load()
	if err != nil {
		return scanner.Target{}, false, err
	}
	host := ""
	for _, d := range a.Domains {
		if !strings.HasPrefix(d, "*.") {
			host = d
			break
		}
	}
	header := http.Header{}
	for name, value := range a.Headers.Request.Set {
		header.Set(name, value)
	}
	return scanner.Target{
		App:  a.Name,
		URL:  a.Upstreams[0].URL,
		Host: host,
		TLS:  tls,
		// The app may answer only requests that carry them.
		Header: header,
		Config: scanner.Config{
			ScanInterval:    a.Scan.Interval,
			CheckInterval:   a.Scan.CheckInterval,
			RequestInterval: a.Scan.RequestInterval,
			ConfirmDelay:    a.Scan.ConfirmDelay,
			MaxRequests:     a.Scan.MaxRequests,
			ExtraPaths:      a.Scan.ExtraPaths,
			ExcludePaths:    a.Scan.ExcludePaths,
		},
	}, true, nil
}
