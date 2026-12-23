package appmap

import (
	"net/url"
	"path"
	"strings"
)

// secretLinks are path segments that are often followed by a one-time code, as
// in /reset-password/x7Kp2. The code opens an account for whoever reads it.
var secretLinks = wordSet(`
	reset recover recovery forgot verify verification confirm confirmation
	activate activation invite invites invitation invitations magic magiclink
	unsubscribe share shared code codes otp key keys apikey signup join
	återställ aterstall bekräfta bekrafta aktivera inbjudan inbjudningar
	avregistrera dela kod nyckel`)

// secretStems do the same anywhere in a segment.
var secretStems = []string{"token", "passw", "secret", "session", "credential", "lösen", "losen", "hemlig"}

// codeExt are files whose names often hold a hash of their content, which is
// not a secret.
var codeExt = map[string]bool{".js": true, ".mjs": true, ".css": true, ".map": true, ".woff": true, ".woff2": true, ".ttf": true}

// MaskPath replaces the parts of a decoded path that look like a secret or tell
// who someone is, so that the path can be logged. The rest is unchanged,
// including attacks and ordinary IDs.
func MaskPath(p string) string {
	segs := strings.Split(p, "/")
	afterLink := false
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		segs[i] = maskSegment(seg, afterLink, i == len(segs)-1)
		afterLink = namesSecret(seg)
	}
	return strings.Join(segs, "/")
}

func namesSecret(seg string) bool {
	lower := strings.ToLower(seg)
	for _, s := range secretStems {
		if strings.Contains(lower, s) {
			return true
		}
	}
	for _, w := range splitWords(seg) {
		if secretLinks[w] {
			return true
		}
	}
	return false
}

func maskSegment(seg string, afterLink, last bool) string {
	// Parameters, as in /cart;jsessionid=1A2B.
	parts := strings.Split(seg, ";")
	for i, part := range parts {
		if name, value, ok := strings.Cut(part, "="); ok && value != "" && (namesSecret(name) || sensitiveName(name)) {
			parts[i] = name + "={masked}"
			continue
		}
		if last && !afterLink && codeExt[path.Ext(part)] {
			continue
		}
		plain := part
		if decoded, err := url.PathUnescape(part); err == nil {
			plain = decoded // encoded twice
		}
		switch kind := classify(plain); {
		case kind == KindUUID || kind == KindToken || kind == KindEmail:
			parts[i] = placeholders[kind]
		case sensitiveValue(plain) || afterLink && !isPlainWord(plain):
			parts[i] = "{masked}"
		}
	}
	return strings.Join(parts, ";")
}

// isPlainWord reports whether s reads like the name of a page. Codes have
// digits or capital letters.
func isPlainWord(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && r != '-' && r != '_' && r != '.' })
}
