package scanner

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Part names one aspect of a response that is compared between visits. Text on
// a page is not compared, since it changes without the application being
// updated.
type Part string

const (
	PartStatus   Part = "status"
	PartType     Part = "type"     // content type
	PartLocation Part = "location" // where a redirect leads
	PartSoftware Part = "software" // Server and X-Powered-By headers, generator tag
	PartForms    Part = "forms"    // forms and their fields
	PartAssets   Part = "assets"   // scripts and style sheets a page loads
	PartBody     Part = "body"     // content of a script, style sheet or API description
)

const statusGone = "gone"

// fingerprint returns the comparable parts of a response.
func (c *client) fingerprint(r *response, d document, forms []Form, isAPIDescription bool) map[Part]string {
	parts := map[Part]string{PartStatus: strconv.Itoa(r.status)}
	set := func(p Part, values ...string) {
		if s := strings.Join(values, "\n"); strings.TrimSpace(s) != "" {
			parts[p] = hash([]byte(s))
		}
	}
	set(PartType, r.mediaType)
	set(PartSoftware, r.header.Get("Server"), r.header.Get("X-Powered-By"), d.generator)
	if r.status >= 300 && r.status < 400 {
		if u, err := url.Parse(r.header.Get("Location")); err == nil {
			set(PartLocation, u.Host+template(u.Path))
		}
		return parts
	}
	var formKeys []string
	for _, f := range forms {
		var fields []string
		for _, field := range f.Fields {
			fields = append(fields, fmt.Sprintf("%q:%s:%t", field.Name, field.Type, field.Required))
		}
		formKeys = append(formKeys, f.Method+" "+template(f.Action)+" "+strings.Join(sortedSet(fields), ","))
	}
	set(PartForms, sortedSet(formKeys)...)
	set(PartAssets, sortedSet(slices.Clone(d.assets))...)
	switch {
	case isAPIDescription, r.mediaType == "text/css", strings.HasSuffix(r.mediaType, "javascript"):
		if len(r.body) > 0 {
			parts[PartBody] = hash(r.body)
		}
	}
	return parts
}

func hash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:12])
}

// diffParts returns the parts that differ, except the ignored ones.
func diffParts(a, b map[Part]string, ignore []Part) []Part {
	var diff []Part
	for _, p := range []Part{PartStatus, PartType, PartLocation, PartSoftware, PartForms, PartAssets, PartBody} {
		if a[p] != b[p] && !slices.Contains(ignore, p) {
			diff = append(diff, p)
		}
	}
	return diff
}

// signature describes how an application answers for an address that does not
// exist. Many answer with 200 and an error page, the start page of a
// single-page app, or a redirect to a login page.
type signature struct {
	status      int
	raw, erased string
}

var (
	longToken = regexp.MustCompile(`[A-Za-z0-9+/_=-]{20,}`)
	digits    = regexp.MustCompile(`[0-9]+`)
)

func signatureOf(r *response) signature {
	content := r.body
	if r.status >= 300 && r.status < 400 {
		location, _, _ := strings.Cut(r.header.Get("Location"), "?")
		content = []byte(location)
	}
	// The address is often repeated in an error page. The start page of a
	// single-page app can instead happen to link to it, so both forms count.
	erased := bytes.ReplaceAll(content, []byte(r.path), nil)
	if p, err := url.PathUnescape(r.path); err == nil {
		erased = bytes.ReplaceAll(erased, []byte(p), nil)
	}
	normalize := func(b []byte) string {
		return hash(digits.ReplaceAll(longToken.ReplaceAll(b, nil), nil))
	}
	return signature{status: r.status, raw: normalize(content), erased: normalize(erased)}
}

func (s signature) matches(o signature) bool {
	return s.status == o.status && (s.raw == o.raw || s.erased == o.erased)
}
