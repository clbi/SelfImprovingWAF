package rules

import "strings"

// pattern is a parsed path template.
type pattern []patternSegment

type patternSegment struct {
	text string // literal text, or the parameter name
	wild bool
}

func parsePattern(template string) pattern {
	parts := strings.Split(strings.TrimPrefix(template, "/"), "/")
	p := make(pattern, len(parts))
	for i, s := range parts {
		if len(s) > 1 && s[0] == '{' && s[len(s)-1] == '}' {
			p[i] = patternSegment{text: s[1 : len(s)-1], wild: true}
		} else {
			p[i] = patternSegment{text: s}
		}
	}
	return p
}

// key is the template without parameter names, so that renaming a parameter
// does not make it another template.
func (p pattern) key() string {
	var b strings.Builder
	for _, s := range p {
		b.WriteByte('/')
		if s.wild {
			b.WriteString("{}")
		} else {
			b.WriteString(s.text)
		}
	}
	return b.String()
}

// match reports whether path fits the template. The result is undetermined
// when that depends on a masked segment.
func (p pattern) match(path []Value) tri {
	if len(p) != len(path) {
		return no
	}
	result := yes
	for i, s := range p {
		switch {
		case s.wild:
		case path[i].Masked:
			result = maybe
		case path[i].Text != s.text:
			return no
		}
	}
	return result
}

// matchesPattern reports whether every path that fits q also fits p.
func (p pattern) matchesPattern(q pattern) bool {
	if len(p) != len(q) {
		return false
	}
	for i := range p {
		if !p[i].wild && (q[i].wild || p[i].text != q[i].text) {
			return false
		}
	}
	return true
}

// yieldsTo reports whether some path fits both templates and belongs to q.
// As in most routers, the leftmost literal segment wins.
func (p pattern) yieldsTo(q pattern) bool {
	if len(p) != len(q) {
		return false
	}
	decided, yields := false, false
	for i := range p {
		if !p[i].wild && !q[i].wild && p[i].text != q[i].text {
			return false
		}
		if !decided && p[i].wild != q[i].wild {
			decided, yields = true, p[i].wild
		}
	}
	return yields
}

// accessSegments prepares a path for an access rule. Apps often treat
// "/admin", "/Admin/", "//admin" and "/admin;x=1" alike, so an access rule
// does too.
func accessSegments(path []Value) []Value {
	out := make([]Value, 0, len(path))
	for _, v := range path {
		if !v.Masked {
			v.Text, _, _ = strings.Cut(v.Text, ";")
			if v.Text == "" || v.Text == "." {
				continue
			}
		}
		out = append(out, v)
	}
	return out
}

// accessMatch reports whether path is prefix or lies below it. Both must have
// passed through accessSegments.
func accessMatch(prefix, path []Value) tri {
	if len(path) < len(prefix) {
		return no
	}
	result := yes
	for i := range prefix {
		switch {
		case path[i].Masked:
			result = maybe
		case !strings.EqualFold(prefix[i].Text, path[i].Text):
			return no
		}
	}
	return result
}

func literalPath(path string) []Value {
	var out []Value
	for _, s := range strings.Split(path, "/") {
		out = append(out, Value{Text: s})
	}
	return accessSegments(out)
}

// tri is a yes/no answer that may be unknown because a value is masked.
type tri uint8

const (
	no tri = iota
	maybe
	yes
)
