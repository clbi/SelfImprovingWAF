package blocklist

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxPrefixLength = 500
	// A shorter prefix, such as / or /a, would block much more than was meant.
	minPrefixLength = 3
)

// ParsePathPrefix reads the start of a path, such as /.env, and returns it in
// lower case. It is written as people read it, without any encoding.
func ParsePathPrefix(s string) (string, error) {
	switch {
	case !strings.HasPrefix(s, "/"):
		return "", errors.New("it must start with /")
	case len(s) > maxPrefixLength:
		return "", fmt.Errorf("it can be at most %d bytes", maxPrefixLength)
	case !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl):
		return "", errors.New("it must be text without control characters")
	case strings.ContainsAny(s, `%?#;\`):
		return "", errors.New(`write it decoded and without a query string; it cannot contain any of % ? # ; \`)
	case utf8.RuneCountInString(strings.ReplaceAll(s, "/", "")) < minPrefixLength:
		return "", fmt.Errorf("it is too wide to block; it needs at least %d characters besides /", minPrefixLength)
	}
	parts := strings.Split(strings.TrimSuffix(s[1:], "/"), "/")
	if slices.ContainsFunc(parts, func(p string) bool { return p == "" || p == "." || p == ".." }) {
		return "", errors.New("it cannot have empty segments, . or ..")
	}
	return strings.ToLower(s), nil
}

const (
	// maxDecoding is how many times a path that is encoded over and over is
	// decoded. No server is known to do it more than twice.
	maxDecoding = 3
	// maxReadings is far more than any path that is not made to confuse.
	maxReadings = 64
	// maxPath keeps a visitor from making the WAF work for long.
	maxPath = 8 << 10
)

// readings returns the ways that servers can read a path, all in lower case.
// They differ in how often they decode it, and in whether they do that before
// or after following "..". It reports false if there are too many ways,
// or if the path is too long.
func readings(escaped string) ([]string, bool) {
	if len(escaped) > maxPath {
		return nil, false
	}
	var all []string
	add := func(s string) {
		if !slices.Contains(all, s) {
			all = append(all, s)
		}
	}
	add(strings.ToLower(escaped))
	for level, from := 0, 0; from < len(all); level++ {
		// What one server has cleaned can be decoded by the next, so each level
		// builds on everything from the one before.
		for i := from; i < len(all) && len(all) <= maxReadings; i++ {
			for _, params := range []bool{false, true} {
				for _, merge := range []bool{false, true} {
					add(clean(all[i], params, merge))
				}
			}
		}
		end := len(all)
		if level < maxDecoding {
			for _, s := range all[from:end] {
				if strings.Contains(s, "%") {
					add(strings.ToLower(decode(s)))
				}
			}
		}
		if len(all) > maxReadings {
			return nil, false
		}
		from = end
	}
	for _, s := range all {
		add(trimSegments(s))
	}
	return all, true
}

// clean follows ".." and removes empty segments. params also removes what
// follows a semicolon in a segment, as Java servers do. merge says whether
// empty segments are gone already when ".." is followed.
func clean(path string, params, merge bool) string {
	var parts []string
	folder := false // the path ends with a slash
	for part := range strings.SplitSeq(strings.ReplaceAll(path, `\`, "/"), "/") {
		if params {
			part, _, _ = strings.Cut(part, ";")
		}
		folder = part == "" || part == "." || part == ".."
		switch part {
		case ".":
		case "":
			if !merge {
				parts = append(parts, "")
			}
		case "..":
			// Before the first segment is the empty text ahead of the first slash.
			if least := map[bool]int{true: 0, false: 1}[merge]; len(parts) > least {
				parts = parts[:len(parts)-1]
			}
		default:
			parts = append(parts, part)
		}
	}
	parts = slices.DeleteFunc(parts, func(p string) bool { return p == "" })
	out := "/" + strings.Join(parts, "/")
	if folder && len(parts) > 0 {
		out += "/"
	}
	return out
}

// trimSegments removes the dots and spaces that Windows ignores at the end of a
// name.
func trimSegments(path string) string {
	parts := strings.Split(path, "/")
	for i, p := range parts {
		if p != "." && p != ".." {
			parts[i] = strings.TrimRight(p, ". ")
		}
	}
	return strings.Join(parts, "/")
}

// decode is url.PathUnescape for servers that leave what is not valid as it is.
func decode(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			high, ok1 := unhex(s[i+1])
			low, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				out.WriteByte(high<<4 | low)
				i += 2
				continue
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
