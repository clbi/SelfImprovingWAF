// Package scanner explores the applications the WAF protects, so that the map
// of an application also covers addresses that no visitor has used yet, and
// notices when an application has been updated.
//
// The scanner is deliberately harmless:
//
//   - it only talks to the targets it is given, which must come from the WAF's
//     own configuration, and never follows a link or redirect to another host;
//   - it only sends GET and HEAD, without cookies or query strings, and does
//     not visit links that look like actions, such as /logout or /delete;
//   - it sends one request at a time per application, at a limited rate, and
//     gives up when the application stops answering.
//
// Requests go straight to the application and not through the WAF's proxy, so
// they never mix with real traffic. Everything found has Origin set to
// OriginScan and must not be counted as normal use.
//
// Only structure is kept (paths, field names, hashes), never response bodies
// or field values.
package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/upstream"
)

// OriginScan marks data that comes from the scanner and not from visitors.
const OriginScan = "scan"

// Config controls how one application is scanned. Zero values mean defaults.
type Config struct {
	// ScanInterval is the time between full scans. Default 24 hours.
	ScanInterval time.Duration
	// CheckInterval is the time between the small checks that look for an
	// updated application, and the wait before a failed scan is retried.
	// Default 5 minutes.
	CheckInterval time.Duration
	// RequestInterval is the shortest time between two requests to the
	// application. Default 500 milliseconds.
	RequestInterval time.Duration
	// ConfirmDelay is the wait before a difference is looked at again, to tell
	// an update from a page that differs every time. Default 5 seconds.
	ConfirmDelay time.Duration
	// Timeout is the limit for one request. Default 10 seconds.
	Timeout time.Duration
	// MaxRequests is the limit for one full scan, not counting the requests
	// that confirm differences. Default 500.
	MaxRequests int
	// MaxBodyBytes is how much of a response is read. Default 1 MiB.
	MaxBodyBytes int64
	// WatchPages is how many known pages a check looks at. Default 10.
	WatchPages int
	// ExtraPaths are looked for in addition to the built-in list.
	ExtraPaths []string
	// ExcludePaths are never requested, and neither is anything below them.
	ExcludePaths []string
}

func (c Config) withDefaults() Config {
	duration := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	duration(&c.ScanInterval, 24*time.Hour)
	duration(&c.CheckInterval, 5*time.Minute)
	duration(&c.RequestInterval, 500*time.Millisecond)
	duration(&c.ConfirmDelay, 5*time.Second)
	duration(&c.Timeout, 10*time.Second)
	if c.MaxRequests <= 0 {
		c.MaxRequests = 500
	}
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = 1 << 20
	}
	if c.WatchPages <= 0 {
		c.WatchPages = 10
	}
	return c
}

// Target is one protected application.
type Target struct {
	// App identifies the application in findings, updates and stored state.
	App string
	// URL is the address of the application itself, behind the WAF. Only the
	// scheme and host are used.
	URL string
	// Host is the public host name, sent in the Host header. Links to it count
	// as links within the application. Default is the host in URL.
	Host string
	// Header is sent with every request.
	Header http.Header
	// TLS says how to recognize an application that speaks HTTPS. It is not
	// used together with Transport.
	TLS upstream.TLS
	// Transport overrides how requests are sent. By default environment proxies are
	// ignored, so that requests only reach the application.
	Transport http.RoundTripper
	Config    Config
}

func (t Target) validate() error {
	if t.App == "" {
		return errors.New("scanner: target has no app name")
	}
	u, err := url.Parse(t.URL)
	if err != nil {
		return fmt.Errorf("scanner: app %q: %w", t.App, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("scanner: app %q: URL must be http or https with a host", t.App)
	}
	return nil
}

// Kind is a rough guess at what an address is for.
type Kind string

const (
	KindPage  Kind = "page"
	KindAdmin Kind = "admin"
	KindLogin Kind = "login"
	KindAPI   Kind = "api"
	KindAsset Kind = "asset"
	// KindExposed is a file that should probably not be reachable, such as
	// /.env or a backup, but was.
	KindExposed Kind = "exposed"
	// KindListing is a directory that shows visitors which files it holds.
	KindListing Kind = "listing"
)

// Source says how the scanner came to know about an address.
type Source string

const (
	SourceRoot     Source = "root"
	SourceWordlist Source = "wordlist"
	SourceLink     Source = "link"
	SourceRobots   Source = "robots"
	SourceSitemap  Source = "sitemap"
	SourceOpenAPI  Source = "openapi"
	SourceKnown    Source = "known" // found by an earlier scan
)

// Finding is one address in an application.
type Finding struct {
	App    string
	Origin string // always OriginScan
	Source Source
	Kind   Kind
	Method string
	Path   string
	// Visited is false for an address the scanner only read about and chose
	// not to request. Status and the fields after it are then empty.
	Visited     bool
	Status      int
	ContentType string
	Forms       []Form
	// QueryParams are parameter names seen in links or API descriptions.
	QueryParams []string
	Time        time.Time
}

// Form is a form on a page. The scanner never submits forms.
type Form struct {
	Method string
	Action string // path; empty if the form is sent to another host
	Fields []Field
}

// Field is an input in a form. Its value is never recorded.
type Field struct {
	Name     string
	Type     string
	Required bool
}

// Trigger says what made the scanner report an update.
type Trigger string

const (
	TriggerCheck  Trigger = "check"  // a periodic check
	TriggerScan   Trigger = "scan"   // a full scan
	TriggerDeploy Trigger = "deploy" // Manager.AppUpdated was called
)

// ChangeKind is how an address changed.
type ChangeKind string

const (
	ChangeAdded    ChangeKind = "added"
	ChangeRemoved  ChangeKind = "removed"
	ChangeModified ChangeKind = "modified"
)

// Change is one address that differs from what the scanner saw before.
type Change struct {
	Path string
	Kind ChangeKind
	// Parts says what differs in a modified address. A new Server header or
	// script bundle often touches every page at once, while PartForms means
	// that the accepted input changed.
	Parts []Part
}

// Update tells that an application has been updated.
//
// One update of an application can be reported several times: quickly with the
// few pages that are watched, and again when a full scan has found more.
// Changes is empty when a deploy was announced but no difference is seen yet.
type Update struct {
	App     string
	Trigger Trigger
	Changes []Change
	Time    time.Time
}

// Sink receives what the scanner learns. Calls for different applications can
// be concurrent.
type Sink interface {
	// RecordFinding is called for every address in every full scan, so the
	// same address is reported repeatedly.
	RecordFinding(context.Context, Finding) error
	// RecordUpdate is called when an application has been updated. If it
	// fails, the differences are detected and reported again later.
	RecordUpdate(context.Context, Update) error
}
