package rules

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"time"
)

// Locations a field can be found in.
const (
	InPath   = "path"
	InQuery  = "query"
	InBody   = "body"
	InHeader = "header"
	InCookie = "cookie"
)

// Value types with a meaning to the rule engine. Other names are allowed and
// are compared literally. TypeString accepts any value, and TypeNumber also
// accepts integers.
const (
	TypeInteger = "integer"
	TypeNumber  = "number"
	TypeBoolean = "boolean"
	TypeString  = "string"
)

// Value is one value from a request.
type Value struct {
	Text string
	// Type is the parser's classification, using the same names as the map.
	Type string
	// Masked is set when the real value was removed before storage. Text and
	// Type are then meaningless.
	Masked bool
}

// FieldValue is one occurrence of a field. A field sent twice appears twice.
type FieldValue struct {
	In   string
	Name string
	Value
}

// Request is the normalised view of a request, live or stored.
type Request struct {
	Method string
	// Path holds the normalised, decoded path split on "/", without the
	// leading slash: "/a/b" is [a b], "/a/" is [a ""] and "/" is [""].
	Path []Value
	// Loose is the path as a forgiving server would read it, without empty
	// segments, parameters after ";" and repeated encoding. It is nil when that
	// makes no difference.
	Loose []Value
	// Ambiguous is set when servers disagree on which address the path leads
	// to, as with an encoded slash.
	Ambiguous bool
	// Fields holds query, body, header and cookie fields. Path parameters are
	// taken from Path.
	Fields []FieldValue
	// Incomplete is set when some query or body fields may be missing, for example because
	// the body was too large or could not be parsed.
	Incomplete bool
	// Client is the address of the client. It may be unset for examples.
	Client netip.Addr

	anyCase bool // compare paths without regard to case
}

// loose is the request as a forgiving server would read it.
func (r *Request) loose() *Request {
	c := *r
	c.anyCase = true
	if r.Loose != nil {
		c.Path = r.Loose
	}
	return &c
}

// Parser gives the normalised view of a live request. It must be the parser
// the map learns with; otherwise differences between the two can be used to
// slip past rules.
//
// Parse must leave the request body readable from the start. Trouble with the
// body is reported through Request.Incomplete. An error means that the request
// could not be interpreted at all. An error or an ambiguous path blocks the
// request if the app has access rules. Client is filled in by the engine.
type Parser interface {
	Parse(app string, r *http.Request) (Request, error)
}

// MapSource gives the current map of an app.
type MapSource interface {
	Snapshot(ctx context.Context, app string) (Snapshot, error)
}

// Snapshot is the map of one app at one moment.
type Snapshot struct {
	Endpoints []MapEndpoint
}

// MapEndpoint describes what has been observed on one endpoint.
type MapEndpoint struct {
	Endpoint
	// LearnedSince is when the current learning period began. An app update
	// that changes the endpoint starts a new period, no earlier than
	// Update.Time, and everything else here describes the current period only.
	LearnedSince time.Time
	FirstSeen    time.Time
	LastSeen     time.Time
	Requests     int
	Sources      int
	Fields       []MapField
}

// MapField describes what has been observed for one field.
type MapField struct {
	FieldRef
	Types []string
	// Min and Max are set for numeric fields.
	Min, Max *float64
	// MaxLength is the longest value in characters, for non-numeric fields.
	MaxLength *int
	// SteadyFor is how many values have come since Min, Max and MaxLength last
	// moved, and 0 while they still move often.
	SteadyFor int
	FirstSeen time.Time
	Sources   int
}

// Widen makes f allow everything that other does. Both describe the same field,
// seen in different places.
func (f *MapField) Widen(other MapField) {
	if len(f.Types) == 0 || len(other.Types) == 0 {
		f.Types = nil // one of them could be anything
	} else {
		f.Types = slices.Clone(f.Types)
		for _, t := range other.Types {
			if !slices.Contains(f.Types, t) {
				f.Types = append(f.Types, t)
			}
		}
	}
	f.Min = wider(f.Min, other.Min, func(a, b float64) bool { return b < a })
	f.Max = wider(f.Max, other.Max, func(a, b float64) bool { return b > a })
	f.MaxLength = wider(f.MaxLength, other.MaxLength, func(a, b int) bool { return b > a })
	f.SteadyFor = min(f.SteadyFor, other.SteadyFor)
	if other.FirstSeen.Before(f.FirstSeen) {
		f.FirstSeen = other.FirstSeen
	}
	f.Sources = max(f.Sources, other.Sources)
}

// wider returns the more allowing of two limits, where nil is no limit.
func wider[T any](a, b *T, further func(a, b T) bool) *T {
	if a == nil || b == nil {
		return nil
	}
	if further(*a, *b) {
		return b
	}
	return a
}

// ExampleSource gives the stored examples of an app.
type ExampleSource interface {
	// EachExample calls fn for each example and stops at the first error.
	EachExample(ctx context.Context, app string, fn func(Example) error) error
}

// Example is one stored request.
type Example struct {
	ID   string
	Time time.Time
	// Source identifies an independent source without saying who it is.
	Source  string
	Request Request
}

// FindingSource gives what the scanner has found in an app.
type FindingSource interface {
	Findings(ctx context.Context, app string) ([]Finding, error)
}

// Finding is a path the scanner found.
type Finding struct {
	Path   string
	Reason string
	// Sensitive marks a path that should not be open to everyone. Only these
	// lead to access rules.
	Sensitive bool
	FoundAt   time.Time
}

// UpdateSource says who noticed that an app was updated.
type UpdateSource string

// Only the scanner and the deploy signal can report an update. Nothing derived
// from visitor traffic may, since a visitor could then pause rules.
const (
	UpdateFromScan   UpdateSource = "scan"
	UpdateFromDeploy UpdateSource = "deploy"
)

// Update reports that an app was updated. The same update may be reported
// several times, as more changes are found.
type Update struct {
	App    string
	Source UpdateSource
	Time   time.Time
	// Changes lists what changed. An empty list pauses nothing.
	Changes []AppChange
}

// Parts of a page that the engine tells apart. They have the same names as in
// the scanner.
const (
	PartForms    = "forms"    // forms and their fields
	PartAssets   = "assets"   // scripts and style sheets the page loads
	PartSoftware = "software" // server and framework version
)

// AppChange is one address that changed in an update.
type AppChange struct {
	// Endpoint is what changed. The path may be a template or a real path, and
	// an empty method means every method.
	Endpoint
	// Parts says what is different. Empty means that this is not known, and
	// then anything may be.
	Parts []string
	// Forms lists where the forms on the page are sent, before and after.
	Forms []Endpoint
}

// affected gives the endpoints whose normal requests may look different after
// the change.
func (c AppChange) affected() []Endpoint {
	if len(c.Parts) == 0 {
		return []Endpoint{c.Endpoint}
	}
	var out []Endpoint
	for _, p := range c.Parts {
		switch {
		case p == PartAssets, p == PartSoftware:
			// A new script bundle or server version shows on every page and
			// says nothing about any one of them. Pausing on it would switch
			// off all learned rules on every release.
		case p == PartForms && len(c.Forms) > 0:
			out = append(out, c.Forms...)
		default:
			out = append(out, c.Endpoint)
		}
	}
	return out
}
