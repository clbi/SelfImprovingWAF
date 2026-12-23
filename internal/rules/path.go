package rules

import (
	"path"
	"strings"
	"unicode"
)

// pattern is a parsed path template.
type pattern []patternSegment

type patternSegment struct {
	text   string // literal text, or the parameter name
	wild   bool
	suffix string // what a parameter's value must end with, as in {file}.js
}

func parsePattern(template string) pattern {
	parts := strings.Split(strings.TrimPrefix(template, "/"), "/")
	p := make(pattern, len(parts))
	for i, s := range parts {
		if end := strings.IndexByte(s, '}'); end > 0 && s[0] == '{' {
			p[i] = patternSegment{text: s[1:end], wild: true, suffix: s[end+1:]}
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
			b.WriteString("{}" + s.suffix)
		} else {
			b.WriteString(s.text)
		}
	}
	return b.String()
}

// match reports whether path fits the template. The result is undetermined
// when that depends on a masked segment.
func (p pattern) match(path []Value, anyCase bool) tri {
	if len(p) != len(path) {
		return no
	}
	result := yes
	for i, s := range p {
		switch {
		case s.wild && s.suffix == "":
		case path[i].Masked:
			result = maybe
		case s.wild:
			if !strings.HasSuffix(path[i].Text, s.suffix) {
				return no
			}
		case path[i].Text != s.text && !(anyCase && strings.EqualFold(path[i].Text, s.text)):
			return no
		}
	}
	return result
}

// covers reports whether every segment that fits q also fits p.
func (p patternSegment) covers(q patternSegment) bool {
	switch {
	case p.wild && q.wild:
		return strings.HasSuffix(q.suffix, p.suffix)
	case p.wild:
		return strings.HasSuffix(q.text, p.suffix)
	}
	return !q.wild && p.text == q.text
}

// matchesPattern reports whether every path that fits q also fits p.
func (p pattern) matchesPattern(q pattern) bool {
	if len(p) != len(q) {
		return false
	}
	for i := range p {
		if !p[i].covers(q[i]) {
			return false
		}
	}
	return true
}

// yieldsTo reports whether some path fits both templates and belongs to q.
// As in most routers, the leftmost more specific segment wins.
func (p pattern) yieldsTo(q pattern) bool {
	if len(p) != len(q) {
		return false
	}
	decided, yields := false, false
	for i := range p {
		pq, qp := p[i].covers(q[i]), q[i].covers(p[i])
		if !pq && !qp {
			return false // no segment fits both
		}
		if !decided && pq != qp {
			decided, yields = true, pq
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
		case !sameSegment(prefix[i].Text, path[i].Text):
			return no
		}
	}
	return result
}

// sameSegment compares segments the way the most forgiving servers do: without
// regard to case, to space around the name or to dots after it, and with an
// extension that only picks a format, as in /admin.json.
func sameSegment(name, seg string) bool {
	blank := func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }
	seg = strings.TrimLeftFunc(seg, blank)
	seg = strings.TrimRightFunc(seg, func(r rune) bool { return blank(r) || r == '.' })
	if strings.EqualFold(name, seg) {
		return true
	}
	ext := path.Ext(seg)
	return ext != "" && path.Ext(name) == "" && !assetExt[strings.ToLower(ext)] &&
		strings.EqualFold(name, strings.TrimSuffix(seg, ext))
}

// assetExt are files that public pages may need, such as /dashboard.js.
var assetExt = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".map": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".svg": true, ".webp": true, ".avif": true, ".ico": true, ".woff": true, ".woff2": true, ".ttf": true,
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
