package adminapi

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/blocklist"
	"github.com/clbi/SelfImprovingWAF/internal/events"
)

// Errors that the interfaces below return to get a specific answer. Any other
// error becomes a 500 without details, and its text is written to the log.
var (
	// ErrNotFound means that the rule does not exist.
	ErrNotFound = errors.New("not found")
	// ErrRuleChanged means that the rule is no longer at the given version.
	ErrRuleChanged = errors.New("rule has changed")
	// ErrRuleState means that the rule's state does not allow the action.
	ErrRuleState = errors.New("action not allowed in the rule's state")
	// ErrScanRunning means that a scan of the app is already in progress.
	ErrScanRunning = errors.New("scan already running")
	// ErrNotScanned means that the configuration turns off scanning of the app,
	// or that it cannot be scanned.
	ErrNotScanned = errors.New("app is not scanned")
)

// Deps are the parts of the WAF that the API reads and controls. All of
// the interfaces, Events, Blocks and Config are required. Implementations must be safe for concurrent use, and their errors
// must not contain example values or secrets, because errors are logged.
//
// Methods that take an app are only called for apps that Apps returned.
type Deps struct {
	// Version and Started describe the running WAF, for the status endpoint.
	Version string
	Started time.Time

	Apps          Apps
	Map           Map
	Examples      Examples
	Rules         Rules
	Scanner       Scanner
	Deploys       Deploys
	Notifications Notifications
	// Events must be the same one after a reload, or its events are lost.
	Events *events.Log
	Blocks *blocklist.List
	// TrustedProxies can not be blocked.
	TrustedProxies []netip.Prefix
	// Config must be the same one after a reload, since it serializes changes.
	Config *ConfigFile
}

// Apps lists the apps in the running configuration.
type Apps interface {
	Apps() []App
}

// Map reads what has been learned about an app.
type Map interface {
	Map(ctx context.Context, app string) (AppMap, error)
	// WriteMarkdown writes the map for a person to read. Names in the map come
	// from traffic, so it must keep them from having any effect as Markdown.
	WriteMarkdown(ctx context.Context, app string, w io.Writer) error
	// Changes returns the changes after since, or all of them if since is zero.
	Changes(ctx context.Context, app string, since time.Time) ([]MapChange, error)
}

// Examples handles stored requests. An empty endpoint means all endpoints.
type Examples interface {
	Examples(ctx context.Context, app, endpoint string) ([]Example, error)
	// DeleteExamples returns how many examples were deleted.
	DeleteExamples(ctx context.Context, app, endpoint string) (int, error)
}

// Rules reads and decides on rules. Approve, Reject and Retire must compare
// the version and make the change as one atomic step.
type Rules interface {
	Rules(ctx context.Context, app string) ([]Rule, error)
	Replay(ctx context.Context, app, id string) (ReplayReport, error)
	Approve(ctx context.Context, app, id string, version int64, by Decider) (Rule, error)
	Reject(ctx context.Context, app, id string, version int64, by Decider) (Rule, error)
	Retire(ctx context.Context, app, id string, version int64, by Decider) (Rule, error)
	// ApproveAll and RejectAll decide on several rules. They return one outcome
	// for each choice, in the same order. An error means that nothing changed.
	ApproveAll(ctx context.Context, app string, choices []RuleChoice, by Decider) ([]RuleOutcome, error)
	RejectAll(ctx context.Context, app string, choices []RuleChoice, by Decider) ([]RuleOutcome, error)
	// EndpointsChanged pauses the learned rules for endpoints that a deploy
	// signal says have changed. It is not called for a signal without a list.
	EndpointsChanged(ctx context.Context, app string, endpoints []string) error
}

// Scanner reads findings and starts scans.
type Scanner interface {
	Findings(ctx context.Context, app string) ([]Finding, error)
	// StartScan returns once the scan has started, without waiting for it.
	StartScan(ctx context.Context, app string) error
}

// Deploys receives deploy signals.
type Deploys interface {
	// AppUpdated returns at once, and the app is then checked and scanned. The
	// error is ErrNotScanned if nothing scans the app.
	AppUpdated(app string) error
}

// Notifications lists things that a person should look at, for all apps.
type Notifications interface {
	Notifications(ctx context.Context) ([]Notification, error)
}

// App is one protected application.
type App struct {
	Name         string   `json:"name"`
	Domains      []string `json:"domains"`
	ApprovalMode string   `json:"approval_mode"`
}

// AppMap is the readable description of an app.
type AppMap struct {
	App       string     `json:"app"`
	UpdatedAt time.Time  `json:"updated_at,omitzero"`
	Endpoints []Endpoint `json:"endpoints"`
}

// Endpoint is a method and a path template with what has been observed there.
type Endpoint struct {
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Requests  int64     `json:"requests"`
	Sources   int       `json:"sources"`
	FirstSeen time.Time `json:"first_seen,omitzero"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
	Statuses  []int     `json:"statuses,omitempty"`
	Fields    []Field   `json:"fields"`
}

// Field is one input of an endpoint. Range applies to numbers, length to text.
type Field struct {
	In        string   `json:"in"` // such as path, query, header or body
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Required  bool     `json:"required"`
	Sensitive bool     `json:"sensitive"`
	Min       *float64 `json:"min,omitempty"`
	Max       *float64 `json:"max,omitempty"`
	MinLength *int     `json:"min_length,omitempty"`
	MaxLength *int     `json:"max_length,omitempty"`
	Sources   int      `json:"sources"`
}

// MapChange is one change to a map. ID is unique within the app.
type MapChange struct {
	ID          string    `json:"id"`
	Time        time.Time `json:"time"`
	Endpoint    string    `json:"endpoint"`
	Kind        string    `json:"kind"`
	Description string    `json:"description"`
}

// Example is a stored request. ID is unique within the app.
type Example struct {
	ID       string         `json:"id"`
	Time     time.Time      `json:"time"`
	Endpoint string         `json:"endpoint"`
	Status   int            `json:"status,omitempty"`
	Fields   []ExampleField `json:"fields"`
}

// ExampleField is one value in an example. The API never sends the value of a
// masked field, even if Value is set.
type ExampleField struct {
	In     string `json:"in"`
	Name   string `json:"name"`
	Value  string `json:"value,omitempty"`
	Masked bool   `json:"masked"`
}

// Rule is a learned rule or an access rule, enforced or not.
type Rule struct {
	ID          string     `json:"id"`
	Version     int64      `json:"version"` // starts at 1
	Kind        string     `json:"kind"`
	State       string     `json:"state"`
	Endpoint    string     `json:"endpoint,omitempty"`
	Field       *RuleField `json:"field,omitempty"` // only for rules on one field
	Condition   string     `json:"condition"`
	Explanation string     `json:"explanation"`
	Evidence    Evidence   `json:"evidence"`
	// Trial is what the rule would have blocked while it was not enforced.
	Trial *Trial `json:"trial,omitempty"`
	// Pending is a change to an enforced or paused rule. Approve and Reject
	// decide on the change when there is one.
	Pending *PendingChange `json:"pending,omitempty"`
	History []RuleEvent    `json:"history,omitempty"`
}

// RuleField names the field that a rule is about.
type RuleField struct {
	In   string `json:"in"`
	Name string `json:"name"`
}

// RuleChoice is a rule and the version of it that a person has seen.
type RuleChoice struct {
	ID      string `json:"id"`
	Version int64  `json:"version"`
}

// RuleOutcome is what became of a RuleChoice. Rule is only set if Err is nil.
type RuleOutcome struct {
	Rule Rule
	Err  error
}

// Trial counts what a rule would have done to live traffic.
type Trial struct {
	Since        time.Time `json:"since"`
	Requests     int64     `json:"requests"`
	WouldBlock   int64     `json:"would_block"`
	Undetermined int64     `json:"undetermined"`
}

// PendingChange is a proposed change to a rule.
type PendingChange struct {
	Remove      bool   `json:"remove,omitempty"` // the map no longer supports the rule
	Loosens     bool   `json:"loosens"`          // lets more requests through
	Condition   string `json:"condition,omitempty"`
	Explanation string `json:"explanation"`
}

// Evidence is what a rule is based on.
type Evidence struct {
	Requests  int64     `json:"requests"`
	Sources   int       `json:"sources"`
	FirstSeen time.Time `json:"first_seen,omitzero"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
	Examples  []string  `json:"examples,omitempty"` // example IDs
	Finding   string    `json:"finding,omitempty"`  // finding ID
}

// Decider tells who made a decision.
type Decider struct {
	// Client is the name of the client whose token was used.
	Client string `json:"client,omitempty"`
	// Actor is who decided according to the client. Nobody has verified it.
	Actor string `json:"actor,omitempty"`
}

// RuleEvent is one step in a rule's history.
type RuleEvent struct {
	Time    time.Time `json:"time"`
	Version int64     `json:"version"`
	State   string    `json:"state"` // what happened, such as approved
	By      string    `json:"by"`    // person or waf
	Decider           // only if a person decided
	Reason  string    `json:"reason,omitempty"`
}

// ReplayReport is the result of testing a rule against stored examples.
type ReplayReport struct {
	From         time.Time `json:"from,omitzero"`
	To           time.Time `json:"to,omitzero"`
	Evaluated    int       `json:"evaluated"`
	WouldBlock   int       `json:"would_block"`
	Undetermined int       `json:"undetermined"`
	Sources      int       `json:"sources"` // independent sources of the would-be blocks
	Examples     []string  `json:"examples,omitempty"`
}

// Finding is something the scanner discovered. ID is unique within the app.
type Finding struct {
	ID          string    `json:"id"`
	Time        time.Time `json:"time"`
	Kind        string    `json:"kind"`
	Endpoint    string    `json:"endpoint,omitempty"`
	Status      int       `json:"status,omitempty"`
	Description string    `json:"description"`
}

// Notification is something a person should look at. ID is unique in the WAF.
type Notification struct {
	ID      string    `json:"id"`
	Time    time.Time `json:"time"`
	App     string    `json:"app,omitempty"`
	Kind    string    `json:"kind"`
	Target  string    `json:"target,omitempty"` // such as a rule or finding ID
	Message string    `json:"message"`
}
