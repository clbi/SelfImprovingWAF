package scanner

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/html"
)

// document is what the scanner reads out of an HTML page.
type document struct {
	links     []string
	assets    []string // scripts and style sheets
	forms     []Form   // Action is still as written on the page
	generator string
	title     string
}

func parseHTML(body []byte) document {
	var d document
	base := ""
	var form *Form
	endForm := func() {
		if form != nil {
			d.forms = append(d.forms, *form)
			form = nil
		}
	}
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		t := z.Token()
		if tt == html.EndTagToken && t.Data == "form" {
			endForm()
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		attr := func(name string) string {
			for _, a := range t.Attr {
				if a.Key == name {
					return a.Val
				}
			}
			return ""
		}
		has := func(name string) bool {
			return slices.ContainsFunc(t.Attr, func(a html.Attribute) bool { return a.Key == name })
		}
		switch t.Data {
		case "title":
			if d.title == "" && z.Next() == html.TextToken {
				d.title = strings.TrimSpace(z.Token().Data)
			}
		case "base":
			if base == "" {
				base = attr("href")
			}
		case "a", "area":
			if has("href") {
				d.links = append(d.links, attr("href"))
			}
		case "iframe", "frame":
			if has("src") {
				d.links = append(d.links, attr("src"))
			}
		case "script":
			if s := attr("src"); s != "" {
				d.assets = append(d.assets, s)
			}
		case "link":
			if slices.Contains(strings.Fields(strings.ToLower(attr("rel"))), "stylesheet") && has("href") {
				d.assets = append(d.assets, attr("href"))
			}
		case "meta":
			if strings.EqualFold(attr("name"), "generator") {
				d.generator = attr("content")
			}
		case "form":
			endForm()
			method := strings.ToUpper(attr("method"))
			if method != "POST" && method != "DIALOG" {
				method = "GET"
			}
			form = &Form{Method: method, Action: attr("action")}
		case "input", "select", "textarea", "button":
			name := attr("name")
			if form == nil || name == "" {
				continue
			}
			kind := t.Data
			if t.Data == "input" {
				if kind = strings.ToLower(attr("type")); kind == "" {
					kind = "text"
				}
			}
			field := Field{Name: name, Type: kind, Required: has("required")}
			if !slices.Contains(form.Fields, field) { // radio buttons share a name
				form.Fields = append(form.Fields, field)
			}
		}
	}
	endForm()
	if base != "" {
		if b, err := url.Parse(base); err == nil {
			resolve := func(s string) string {
				if u, err := b.Parse(s); err == nil {
					return u.String()
				}
				return s
			}
			for i := range d.links {
				d.links[i] = resolve(d.links[i])
			}
			for i := range d.assets {
				d.assets[i] = resolve(d.assets[i])
			}
			for i, f := range d.forms {
				if f.Action != "" {
					d.forms[i].Action = resolve(f.Action)
				}
			}
		}
	}
	return d
}

// parseRobots returns the paths and sitemaps named in a robots.txt. Paths with
// wildcards are skipped, since they do not name an address.
func parseRobots(body []byte) (paths, sitemaps []string) {
	s := bufio.NewScanner(bytes.NewReader(body))
	for s.Scan() {
		line, _, _ := strings.Cut(s.Text(), "#")
		key, value, ok := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		if !ok || value == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "allow", "disallow":
			if value = strings.TrimSuffix(value, "$"); !strings.Contains(value, "*") {
				paths = append(paths, value)
			}
		case "sitemap":
			sitemaps = append(sitemaps, value)
		}
	}
	return paths, sitemaps
}

// parseSitemap returns the addresses in a sitemap, and whether they are
// themselves sitemaps.
func parseSitemap(body []byte) (locs []string, index bool) {
	d := xml.NewDecoder(bytes.NewReader(body))
	inLoc := false
	for {
		t, err := d.Token()
		if err != nil {
			return locs, index
		}
		switch t := t.(type) {
		case xml.StartElement:
			inLoc = t.Name.Local == "loc"
			index = index || t.Name.Local == "sitemapindex"
		case xml.EndElement:
			inLoc = false
		case xml.CharData:
			if s := strings.TrimSpace(string(t)); inLoc && s != "" {
				locs = append(locs, s)
			}
		}
	}
}

type operation struct {
	method, path string
	params       []string
}

// parseOpenAPI returns the operations in an OpenAPI or Swagger description in
// JSON. ok is false if body is something else.
func parseOpenAPI(body []byte) (ops []operation, ok bool) {
	var doc struct {
		OpenAPI  string `json:"openapi"`
		Swagger  string `json:"swagger"`
		BasePath string `json:"basePath"`
		Servers  []struct {
			URL string `json:"url"`
		} `json:"servers"`
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if json.Unmarshal(body, &doc) != nil || (doc.OpenAPI == "" && doc.Swagger == "") {
		return nil, false
	}
	prefix := doc.BasePath
	if len(doc.Servers) > 0 {
		if u, err := url.Parse(doc.Servers[0].URL); err == nil {
			prefix = u.Path
		}
	}
	prefix = strings.TrimSuffix(prefix, "/")
	for p, item := range doc.Paths {
		for method, raw := range item {
			switch method {
			case "get", "head", "post", "put", "patch", "delete", "options":
			default:
				continue
			}
			var op struct {
				Parameters []struct {
					Name string `json:"name"`
					In   string `json:"in"`
				} `json:"parameters"`
			}
			_ = json.Unmarshal(raw, &op) // an odd parameter list still leaves the address
			o := operation{method: strings.ToUpper(method), path: prefix + p}
			for _, param := range op.Parameters {
				if param.In == "query" && param.Name != "" {
					o.params = append(o.params, param.Name)
				}
			}
			o.params = sortedSet(o.params)
			ops = append(ops, o)
		}
	}
	slices.SortFunc(ops, func(a, b operation) int {
		return strings.Compare(a.path+" "+a.method, b.path+" "+b.method)
	})
	return ops, true
}

var idSegment = regexp.MustCompile(`^([0-9]+|[0-9a-fA-F-]{16,})$`)

// template replaces segments that look like identifiers, so that /item/1 and
// /item/2 count as the same kind of address.
func template(p string) string {
	segments := strings.Split(p, "/")
	for i, s := range segments {
		if idSegment.MatchString(s) {
			segments[i] = "{id}"
		}
	}
	return strings.Join(segments, "/")
}

func sortedSet(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}
