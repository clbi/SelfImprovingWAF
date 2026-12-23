package crs

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Mode decides what happens to a request that looks like an attack.
type Mode string

const (
	// ModeBlock answers attacks with an error instead of passing them on. It is the default.
	ModeBlock Mode = "block"
	// ModeDetect reports attacks but lets them through.
	ModeDetect Mode = "detect"
	// ModeOff turns the protection off.
	ModeOff Mode = "off"
)

// Defaults used for fields that are left at their zero value.
const (
	DefaultParanoiaLevel            = 1
	DefaultInboundThreshold         = 5
	DefaultOutboundThreshold        = 4
	DefaultRequestBodyLimit         = 12_500 * 1024
	DefaultRequestBodyInMemoryLimit = 128 * 1024
	DefaultResponseBodyLimit        = 512 * 1024
)

// The Core Rule Set itself only allows GET, HEAD, POST and OPTIONS, which would block every REST API.
var defaultMethods = []string{"GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE"}

var defaultContentTypes = []string{
	"application/x-www-form-urlencoded",
	"multipart/form-data",
	"text/xml",
	"application/xml",
	"application/soap+xml",
	"application/json",
}

// Config is the known-attack protection of one app. The zero value is a working setup that blocks.
type Config struct {
	Mode Mode

	// ParanoiaLevel is 1 to 4. Higher levels catch more, and block more legitimate traffic.
	ParanoiaLevel int

	// InboundThreshold and OutboundThreshold are the anomaly scores at which a request or a
	// response is blocked. One critical match scores 5.
	InboundThreshold  int
	OutboundThreshold int

	// AllowedMethods replaces the allowed HTTP methods.
	AllowedMethods []string

	// ExtraContentTypes are allowed for request bodies in addition to forms, multipart, XML and
	// JSON. Only bodies in those formats and "+json" types are parsed into fields; other bodies
	// get much weaker inspection, so allow only what the app needs.
	ExtraContentTypes []string

	// RequestBodyLimit is the largest request body in bytes. Larger ones are refused with 413 in
	// ModeBlock. In ModeDetect they pass, and only the part within the limit is inspected.
	RequestBodyLimit int

	// RequestBodyInMemoryLimit is how much of a body is kept in memory before it moves to a
	// temporary file.
	RequestBodyInMemoryLimit int

	// InspectResponses also looks for leaks, such as database errors, in HTML, XML and plain text
	// responses. It holds back up to ResponseBodyLimit bytes of each such response, which delays
	// streaming, and it cannot read responses that the app has already compressed.
	InspectResponses  bool
	ResponseBodyLimit int

	// Exclusions switch rules off where they block legitimate traffic.
	Exclusions []Exclusion

	// OnEvent is called once for each request that matched a rule or was blocked, when the request
	// has finished. It runs on the request's goroutine, possibly for many requests at once, so it
	// must be fast and safe for concurrent use.
	OnEvent func(Event)
}

// Exclusion switches rules off for a part of the app.
type Exclusion struct {
	// Path covers that path and everything below it. Empty covers the whole app.
	Path string
	// Rules are the rule IDs to switch off, as reported in Match.RuleID. Empty means every rule,
	// which needs Params: for free text that can look like anything, such as a password.
	Rules []int
	// Params limits the exclusion to these request parameters. Empty covers the whole request.
	Params []string
	// Bodies are content types whose bodies are not inspected at all, for uploads that are not
	// fields, such as files and Git's packs. They are not held back or limited in size either. It
	// is used alone or with Path. An app that ignores the content type can then be sent anything,
	// so prefer a path. The types must also be allowed.
	Bodies []string
}

// Event describes a request that matched at least one rule or was blocked. It names the fields
// that matched but never holds their values, since those can be sensitive.
type Event struct {
	Time time.Time
	// ID is also shown to the client on the block page.
	ID       string
	ClientIP string
	Host     string
	Method   string
	// Path is without the query string.
	Path      string
	UserAgent string

	Blocked bool
	// WouldBlock is set in ModeDetect for requests that ModeBlock would have stopped.
	WouldBlock bool
	// Status is the status code sent when Blocked.
	Status int
	// InboundScore is the anomaly score of the request.
	InboundScore int
	// Matches is empty when a request was blocked for its size alone.
	Matches []Match
}

// Match is one rule that matched.
type Match struct {
	RuleID   int
	Message  string
	Severity string
	// Tags classify the attack, such as "attack-sqli".
	Tags []string
	// Fields are where the rule matched, such as "ARGS_POST:comment".
	Fields []string
}

var (
	methodRE      = regexp.MustCompile(`^[A-Z]+$`)
	contentTypeRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$`)
	pathRE        = regexp.MustCompile(`^/[A-Za-z0-9/._~-]*$`)
	paramRE       = regexp.MustCompile(`^[A-Za-z0-9_.\[\]-]+$`)
)

func orDefault(v *int, def int) {
	if *v == 0 {
		*v = def
	}
}

func (c Config) withDefaults() Config {
	if c.Mode == "" {
		c.Mode = ModeBlock
	}
	orDefault(&c.ParanoiaLevel, DefaultParanoiaLevel)
	orDefault(&c.InboundThreshold, DefaultInboundThreshold)
	orDefault(&c.OutboundThreshold, DefaultOutboundThreshold)
	orDefault(&c.RequestBodyLimit, DefaultRequestBodyLimit)
	orDefault(&c.RequestBodyInMemoryLimit, min(DefaultRequestBodyInMemoryLimit, c.RequestBodyLimit))
	orDefault(&c.ResponseBodyLimit, DefaultResponseBodyLimit)
	if len(c.AllowedMethods) == 0 {
		c.AllowedMethods = defaultMethods
	}
	return c
}

// Validate reports every problem in the config. Values end up in rule directives, so anything
// that could change the meaning of a directive is refused.
func (c Config) Validate() error {
	c = c.withDefaults()
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	switch c.Mode {
	case ModeBlock, ModeDetect, ModeOff:
	default:
		bad("mode %q: must be block, detect or off", c.Mode)
	}
	if c.ParanoiaLevel < 1 || c.ParanoiaLevel > 4 {
		bad("paranoia level %d: must be 1 to 4", c.ParanoiaLevel)
	}
	for _, f := range []struct {
		name  string
		value int
	}{
		{"inbound threshold", c.InboundThreshold},
		{"outbound threshold", c.OutboundThreshold},
		{"request body limit", c.RequestBodyLimit},
		{"request body in-memory limit", c.RequestBodyInMemoryLimit},
		{"response body limit", c.ResponseBodyLimit},
	} {
		if f.value < 0 {
			bad("%s %d: must be positive", f.name, f.value)
		}
	}
	if c.RequestBodyInMemoryLimit > c.RequestBodyLimit {
		bad("request body in-memory limit %d: must not exceed the request body limit %d",
			c.RequestBodyInMemoryLimit, c.RequestBodyLimit)
	}
	for _, m := range c.AllowedMethods {
		if !methodRE.MatchString(m) {
			bad("allowed method %q: must be upper-case letters", m)
		}
	}
	for _, t := range c.ExtraContentTypes {
		if !contentTypeRE.MatchString(t) {
			bad("content type %q: must look like application/pdf, in lower case and without parameters", t)
		}
	}
	for i, e := range c.Exclusions {
		if e.Path != "" && (!pathRE.MatchString(e.Path) || strings.Contains(e.Path, "//") || strings.Contains(e.Path, "/.")) {
			bad("exclusion %d: path %q: must be a plain path that starts with /", i+1, e.Path)
		}
		if len(e.Rules) == 0 && len(e.Params) == 0 && len(e.Bodies) == 0 {
			bad("exclusion %d: needs at least one rule, parameter or body type", i+1)
		}
		if len(e.Bodies) > 0 && len(e.Rules)+len(e.Params) > 0 {
			bad("exclusion %d: bodies cannot be combined with rules or params", i+1)
		}
		for _, t := range e.Bodies {
			if !contentTypeRE.MatchString(t) || hasFields(t) {
				bad("exclusion %d: body type %q: must look like application/pdf, in lower case, and not be a form, JSON or XML", i+1, t)
			}
		}
		for _, id := range e.Rules {
			if !excludable(id) {
				bad("exclusion %d: rule %d is not a detection rule", i+1, id)
			}
		}
		for _, p := range e.Params {
			if !paramRE.MatchString(p) {
				bad("exclusion %d: parameter %q has unsupported characters", i+1, p)
			}
		}
	}
	return errors.Join(errs...)
}

// hasFields reports whether bodies of the type are parsed into fields.
func hasFields(contentType string) bool {
	return contentType == "application/x-www-form-urlencoded" || strings.HasPrefix(contentType, "multipart/") ||
		strings.Contains(contentType, "json") || strings.Contains(contentType, "xml")
}

// excludable reports whether a rule looks for attacks. The others set up the rule set or add up
// the score, and switching one of them off would silently disable the whole protection.
func excludable(id int) bool {
	if id == ruleBodyParse || id == ruleMultipart {
		return true
	}
	return id >= 911000 && id < 960000 && !isScoring(id)
}

func isScoring(id int) bool {
	group := id / 1000
	return group == 949 || group == 959 || group == 980
}
