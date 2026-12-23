package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// State is where a rule is in its life.
type State string

const (
	StateProposed State = "proposed" // in shadow, not enforced
	StateActive   State = "active"   // enforced
	StatePaused   State = "paused"   // only logs, after an app update
	StateRejected State = "rejected" // turned down by a person
	StateRetired  State = "retired"  // no longer enforced or relevant
)

func (s State) valid() bool {
	switch s {
	case StateProposed, StateActive, StatePaused, StateRejected, StateRetired:
		return true
	}
	return false
}

// Rule is one rule of an app.
type Rule struct {
	ID string `json:"id"`
	// Version changes whenever something a person decides on changes. It must
	// be given back when approving, rejecting or retiring.
	Version     int       `json:"version"`
	App         string    `json:"app"`
	Kind        Kind      `json:"kind"`
	Endpoint    Endpoint  `json:"endpoint"`
	Field       *FieldRef `json:"field,omitempty"`
	State       State     `json:"state"`
	Condition   Condition `json:"condition"`
	Explanation string    `json:"explanation"`
	Evidence    Evidence  `json:"evidence"`
	// Trial is what the rule would have blocked while proposed or paused.
	Trial *Trial `json:"trial,omitempty"`
	// Blocked counts the requests the rule has blocked.
	Blocked int64 `json:"blocked"`
	// Pending is a change to an active or paused rule. The rule keeps its
	// condition until the change is applied.
	Pending *Change `json:"pending,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	// PausedAt is when the rule was last paused.
	PausedAt time.Time `json:"paused_at,omitzero"`
	// UpdatedAt is the latest app update that touched the endpoint. Evidence
	// from before it does not count.
	UpdatedAt time.Time `json:"app_updated_at,omitzero"`
	// Reminded is set when a person has been told that the rule is stuck.
	Reminded bool `json:"reminded,omitempty"`
	// Declined is the condition a person last said no to.
	Declined        *Condition `json:"declined,omitempty"`
	DeclinedRemoval bool       `json:"declined_removal,omitempty"`
	// ApprovalOnly is set once a person has turned the rule down or retired
	// it. From then on the rule never activates itself.
	ApprovalOnly bool    `json:"approval_only,omitempty"`
	History      []Entry `json:"history"`
}

// Change is a proposed change to an enforced rule.
type Change struct {
	// Remove means the map no longer supports the rule at all. Condition is
	// then empty.
	Remove      bool      `json:"remove,omitempty"`
	Condition   Condition `json:"condition"`
	Loosens     bool      `json:"loosens"`
	Explanation string    `json:"explanation"`
	Trial       *Trial    `json:"trial,omitempty"`
}

// Evidence is what the map bases a rule on.
type Evidence struct {
	// Since is the start of the period the evidence comes from.
	Since    time.Time `json:"since"`
	LastSeen time.Time `json:"last_seen,omitzero"`
	Sources  int       `json:"sources"`
	Requests int       `json:"requests"`
	Reason   string    `json:"reason,omitempty"`
	// Endpoints is where a field was seen, for a rule about the whole app.
	Endpoints []Endpoint `json:"endpoints,omitempty"`
}

// Trial counts what a condition would have done to live traffic. Requests
// that an enforced rule already blocked are not counted.
type Trial struct {
	Since            time.Time `json:"since"`
	Requests         int64     `json:"requests"`
	Hits             int64     `json:"hits"`
	Undetermined     int64     `json:"undetermined"`
	LastHit          time.Time `json:"last_hit,omitzero"`
	LastUndetermined time.Time `json:"last_undetermined,omitzero"`
	// Against is when each of the latest independent sources last sent
	// something that spoke against the condition, newest first. It holds at
	// most maxObjectors times.
	Against []time.Time `json:"against,omitempty"`
}

// quietSince reports whether fewer than the given number of independent sources
// have spoken against the condition since t.
func (tr Trial) quietSince(t time.Time, sources int) bool {
	n := 0
	for _, at := range tr.Against {
		if at.After(t) {
			n++
		}
	}
	return !tr.Since.After(t) && n < sources
}

// Entry is one line of a rule's history.
type Entry struct {
	Time    time.Time `json:"time"`
	Action  string    `json:"action"`
	By      string    `json:"by"`
	Decider           // only if a person decided
	Version int       `json:"version"`
	// Explanation is the rule in words after the action.
	Explanation string `json:"explanation"`
}

// Decider tells who made a decision.
type Decider struct {
	// Client is the name of the admin API client that sent the decision.
	Client string `json:"client,omitempty"`
	// Actor is who decided according to the client. Nobody has verified it.
	Actor string `json:"actor,omitempty"`
}

// Values of Entry.By.
const (
	ByPerson = "person"
	ByWAF    = "waf"
)

const maxHistory = 100

func (r *Rule) log(now time.Time, by, action string) {
	r.Version++
	keep := r.History
	if len(keep) >= maxHistory {
		keep = keep[len(keep)-maxHistory+1:]
	}
	// Copied, because older snapshots of the rule share the backing array.
	r.History = append(slices.Clone(keep), Entry{
		Time: now, Action: action, By: by, Version: r.Version, Explanation: r.Explanation,
	})
}

func (r *Rule) field() FieldRef {
	if r.Field == nil {
		return FieldRef{}
	}
	return *r.Field
}

// ruleID is the same every time a rule for the same thing is generated.
func ruleID(app string, kind Kind, endpoint Endpoint, field FieldRef) string {
	path := parsePattern(endpoint.Path).key()
	if kind == KindAccess {
		path = strings.ToLower(endpoint.Path)
	}
	if field.In == InPath {
		// The parameter's position identifies it, not its name.
		for i, s := range parsePattern(endpoint.Path) {
			if s.wild && s.text == field.Name {
				field.Name = strconv.Itoa(i)
				break
			}
		}
	}
	sum := sha256.New()
	for _, s := range []string{app, string(kind), endpoint.Method, path, field.In, field.Name} {
		fmt.Fprintf(sum, "%d:%s", len(s), s)
	}
	return "r_" + hex.EncodeToString(sum.Sum(nil)[:8])
}

func explain(kind Kind, endpoint Endpoint, field FieldRef, c Condition) string {
	where := field.String() + " of " + endpoint.String()
	if endpoint == (Endpoint{}) {
		where = field.In + " " + strconv.Quote(field.Name)
	}
	switch kind {
	case KindMethod:
		return fmt.Sprintf("Only %s is allowed on %s.", strings.Join(c.Methods, ", "), endpoint)
	case KindUnknownField:
		if len(c.Fields) == 0 {
			return fmt.Sprintf("%s takes no query or body fields.", endpoint)
		}
		names := make([]string, len(c.Fields))
		for i, f := range c.Fields {
			names[i] = fmt.Sprintf("%q (%s)", f.Name, f.In)
		}
		return fmt.Sprintf("%s only takes the fields %s.", endpoint, strings.Join(names, ", "))
	case KindType:
		return fmt.Sprintf("The %s must be of type %s.", where, strings.Join(c.Types, " or "))
	case KindLimits:
		var limits []string
		if c.Min != nil {
			limits = append(limits, "at least "+formatNumber(*c.Min))
		}
		if c.Max != nil {
			limits = append(limits, "at most "+formatNumber(*c.Max))
		}
		if c.MaxLength != nil {
			limits = append(limits, fmt.Sprintf("no longer than %d characters", *c.MaxLength))
		}
		return fmt.Sprintf("The %s must be %s.", where, strings.Join(limits, " and "))
	case KindUnknownPath:
		return fmt.Sprintf("Only the %d known paths can be reached.", len(c.Paths))
	case KindAccess:
		return fmt.Sprintf("%s and everything below it can only be reached from %s.", endpoint, joinNetworks(c.Networks))
	}
	return ""
}

func formatNumber(n float64) string { return strconv.FormatFloat(n, 'f', -1, 64) }

func joinNetworks(networks []netip.Prefix) string {
	s := make([]string, len(networks))
	for i, n := range networks {
		s[i] = n.String()
	}
	return strings.Join(s, ", ")
}
