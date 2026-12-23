package rules

import (
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"unicode/utf8"
)

// Kind is the kind of a rule.
type Kind string

const (
	KindMethod       Kind = "method"        // method not allowed on a path
	KindUnknownField Kind = "unknown_field" // field not on the map
	KindType         Kind = "type"          // field has the wrong type
	KindLimits       Kind = "limits"        // number out of range, or text too long
	KindUnknownPath  Kind = "unknown_path"  // path not on the map
	KindAccess       Kind = "access"        // path only reachable from some networks
)

func (k Kind) valid() bool {
	switch k {
	case KindMethod, KindUnknownField, KindType, KindLimits, KindUnknownPath, KindAccess:
		return true
	}
	return false
}

// learned reports whether the rule comes from the map, which means that it
// pauses on updates and fails open.
func (k Kind) learned() bool { return k != KindAccess }

// selfActivating reports whether the kind may activate without approval.
func (k Kind) selfActivating() bool { return k != KindAccess && k != KindUnknownPath }

// Endpoint is a method and a path template. The method is empty where it does
// not matter.
type Endpoint struct {
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
}

func (e Endpoint) String() string {
	if e.Method == "" {
		return e.Path
	}
	return e.Method + " " + e.Path
}

// FieldRef names a field.
type FieldRef struct {
	In   string `json:"in"`
	Name string `json:"name"`
}

func (f FieldRef) String() string { return f.In + " field " + strconv.Quote(f.Name) }

// Condition is what a rule demands of a request. Which members are used
// depends on the kind of the rule.
type Condition struct {
	// Except lists templates that overlap the rule's own path and win over it,
	// such as /users/me for a rule on /users/{id}.
	Except []string `json:"except,omitempty"`

	Methods   []string       `json:"methods,omitempty"`    // KindMethod
	Fields    []FieldRef     `json:"fields,omitempty"`     // KindUnknownField
	Types     []string       `json:"types,omitempty"`      // KindType
	Min       *float64       `json:"min,omitempty"`        // KindLimits
	Max       *float64       `json:"max,omitempty"`        // KindLimits
	MaxLength *int           `json:"max_length,omitempty"` // KindLimits
	Paths     []string       `json:"paths,omitempty"`      // KindUnknownPath
	Networks  []netip.Prefix `json:"networks,omitempty"`   // KindAccess
}

// change says how one condition differs from another.
type change uint8

const (
	same change = iota
	tighter
	looser // lets at least something more through
)

// compare says what replacing old with next would do. Anything that is not
// certainly tighter counts as looser.
func compare(old, next Condition) change {
	nextInOld := allIn(next.Methods, old.Methods) &&
		allIn(next.Fields, old.Fields) &&
		allIn(next.Paths, old.Paths) &&
		allIn(next.Except, old.Except) &&
		all(next.Types, func(t string) bool { return typeAllowed(old.Types, t) }) &&
		all(next.Networks, func(p netip.Prefix) bool { return networkAllowed(old.Networks, p) }) &&
		boundWithin(next.Max, old.Max) &&
		boundWithin(negate(next.Min), negate(old.Min)) &&
		boundWithin(next.MaxLength, old.MaxLength)
	if !nextInOld {
		return looser
	}
	oldInNext := allIn(old.Methods, next.Methods) &&
		allIn(old.Fields, next.Fields) &&
		allIn(old.Paths, next.Paths) &&
		allIn(old.Except, next.Except) &&
		all(old.Types, func(t string) bool { return typeAllowed(next.Types, t) }) &&
		all(old.Networks, func(p netip.Prefix) bool { return networkAllowed(next.Networks, p) }) &&
		boundWithin(old.Max, next.Max) &&
		boundWithin(negate(old.Min), negate(next.Min)) &&
		boundWithin(old.MaxLength, next.MaxLength)
	if oldInNext {
		return same
	}
	return tighter
}

func all[T any](list []T, ok func(T) bool) bool {
	return !slices.ContainsFunc(list, func(v T) bool { return !ok(v) })
}

func allIn[T comparable](list, in []T) bool {
	return all(list, func(v T) bool { return slices.Contains(in, v) })
}

// boundWithin reports whether upper bound a is at least as strict as b, where
// nil is no bound.
func boundWithin[T int | float64](a, b *T) bool {
	return b == nil || (a != nil && *a <= *b)
}

func negate(v *float64) *float64 {
	if v == nil {
		return nil
	}
	n := -*v
	return &n
}

func typeAllowed(allowed []string, t string) bool {
	return slices.ContainsFunc(allowed, func(a string) bool {
		return a == t || a == TypeString || (a == TypeNumber && t == TypeInteger)
	})
}

func networkAllowed(allowed []netip.Prefix, p netip.Prefix) bool {
	return slices.ContainsFunc(allowed, func(a netip.Prefix) bool {
		return a.Bits() <= p.Bits() && a.Contains(p.Addr())
	})
}

// Verdict is the outcome of testing one request against one rule.
type Verdict uint8

const (
	// NotApplicable means the rule is about other requests.
	NotApplicable Verdict = iota
	Allowed
	Violates
	// Undetermined means a masked or missing value decides the outcome.
	Undetermined
)

func (v Verdict) String() string {
	return [...]string{"not applicable", "allowed", "violates", "undetermined"}[v]
}

// matcher is a condition prepared for evaluation.
type matcher struct {
	kind   Kind
	method string
	field  FieldRef
	cond   Condition
	path   pattern // empty when the rule is about the whole app
	except []pattern
	known  []pattern // KindUnknownPath
	prefix []Value   // KindAccess
}

func newMatcher(kind Kind, endpoint Endpoint, field FieldRef, cond Condition) *matcher {
	m := &matcher{kind: kind, method: endpoint.Method, field: field, cond: cond}
	switch kind {
	case KindAccess:
		m.prefix = literalPath(endpoint.Path)
	case KindUnknownPath:
		for _, p := range cond.Paths {
			m.known = append(m.known, parsePattern(p))
		}
	default:
		if endpoint.Path != "" {
			m.path = parsePattern(endpoint.Path)
		}
		for _, p := range cond.Except {
			m.except = append(m.except, parsePattern(p))
		}
	}
	return m
}

// scope reports whether the rule is about the request's path.
func (m *matcher) scope(path []Value, anyCase bool) tri {
	if len(m.path) == 0 {
		return yes
	}
	result := m.path.match(path, anyCase)
	for _, e := range m.except {
		if result == no {
			break
		}
		switch e.match(path, anyCase) {
		case yes:
			return no
		case maybe:
			result = maybe
		}
	}
	return result
}

func (m *matcher) evaluate(req *Request) Verdict {
	switch m.kind {
	case KindAccess:
		return m.evaluateAccess(req)
	case KindUnknownPath:
		return m.evaluateUnknownPath(req)
	}
	method := req.Method
	if method == http.MethodHead && m.method == http.MethodGet {
		// Apps handle HEAD like GET, so it must not be a way around the rules.
		method = http.MethodGet
	}
	if m.method != "" && m.method != method {
		return NotApplicable
	}
	scope := m.scope(req.Path, req.anyCase)
	if scope == no {
		return NotApplicable
	}
	verdict := m.evaluateInScope(req)
	if scope == maybe && verdict != NotApplicable {
		return Undetermined
	}
	return verdict
}

func (m *matcher) evaluateAccess(req *Request) Verdict {
	switch accessMatch(m.prefix, accessSegments(req.loose().Path)) {
	case no:
		return NotApplicable
	case maybe:
		return Undetermined
	}
	client := req.Client.Unmap().WithZone("")
	if !client.IsValid() {
		return Undetermined
	}
	if slices.ContainsFunc(m.cond.Networks, func(p netip.Prefix) bool { return p.Contains(client) }) {
		return Allowed
	}
	return Violates
}

func (m *matcher) evaluateUnknownPath(req *Request) Verdict {
	verdict := Violates
	for _, p := range m.known {
		switch p.match(req.Path, req.anyCase) {
		case yes:
			return Allowed
		case maybe:
			verdict = Undetermined
		}
	}
	return verdict
}

func (m *matcher) evaluateInScope(req *Request) Verdict {
	switch m.kind {
	case KindMethod:
		if slices.Contains(m.cond.Methods, req.Method) {
			return Allowed
		}
		return Violates
	case KindUnknownField:
		for _, f := range req.Fields {
			if checkedForUnknown(f.In) && !slices.Contains(m.cond.Fields, FieldRef{In: f.In, Name: f.Name}) {
				return Violates
			}
		}
		if req.Incomplete {
			return Undetermined
		}
		return Allowed
	}

	// The remaining kinds look at every occurrence of one field.
	verdict := NotApplicable
	if req.Incomplete && checkedForUnknown(m.field.In) {
		// The field may be in the part that could not be read.
		verdict = Undetermined
	}
	check := func(v Value) bool {
		switch m.evaluateValue(v) {
		case Violates:
			return false
		case Undetermined:
			verdict = Undetermined
		case Allowed:
			if verdict == NotApplicable {
				verdict = Allowed
			}
		}
		return true
	}
	if m.field.In == InPath {
		for i, s := range m.path {
			if s.wild && s.text == m.field.Name && !check(req.Path[i]) {
				return Violates
			}
		}
		return verdict
	}
	for _, f := range req.Fields {
		if f.In == m.field.In && f.Name == m.field.Name && !check(f.Value) {
			return Violates
		}
	}
	return verdict
}

// checkedForUnknown reports whether unknown fields matter in a location.
// Browsers and proxies add headers and cookies of their own.
func checkedForUnknown(in string) bool { return in == InQuery || in == InBody }

func (m *matcher) evaluateValue(v Value) Verdict {
	if v.Masked {
		return Undetermined
	}
	if m.kind == KindType {
		switch {
		case v.Type == "":
			return Undetermined
		case typeAllowed(m.cond.Types, v.Type):
			return Allowed
		}
		return Violates
	}
	if m.cond.MaxLength != nil && utf8.RuneCountInString(v.Text) > *m.cond.MaxLength {
		return Violates
	}
	if m.cond.Min != nil || m.cond.Max != nil {
		// Text that is no number is the type rule's business.
		numeric := v.Type == TypeInteger || v.Type == TypeNumber
		n, err := strconv.ParseFloat(v.Text, 64)
		switch {
		case !numeric:
		case math.IsNaN(n), err != nil && !math.IsInf(n, 0):
			return Violates
		case m.cond.Min != nil && n < *m.cond.Min, m.cond.Max != nil && n > *m.cond.Max:
			return Violates
		}
	}
	return Allowed
}
