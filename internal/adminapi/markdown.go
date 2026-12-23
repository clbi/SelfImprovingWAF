package adminapi

import (
	"bytes"
	"fmt"
	"mime"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// prefersMarkdown reports whether Accept ranks text/markdown at least as high
// as JSON. JSON is the default.
func prefersMarkdown(accept []string) bool {
	var markdown, json float64
	for part := range strings.SplitSeq(strings.Join(accept, ","), ",") {
		mediaType, params, err := mime.ParseMediaType(part)
		if err != nil {
			continue
		}
		q := 1.0
		if v, ok := params["q"]; ok {
			if q, err = strconv.ParseFloat(v, 64); err != nil {
				continue
			}
		}
		switch mediaType {
		case "text/markdown":
			markdown = q
		case "application/json":
			json = q
		}
	}
	return markdown > 0 && markdown >= json
}

// renderMap writes the map as Markdown. Names in the map come from traffic, so
// a visitor can choose them; code makes sure they stay plain text.
func renderMap(m AppMap) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Map of %s\n\n", code(m.App))
	if !m.UpdatedAt.IsZero() {
		fmt.Fprintf(&b, "Updated %s. ", day(m.UpdatedAt))
	}
	fmt.Fprintf(&b, "Endpoints: %d.\n", len(m.Endpoints))
	for _, e := range m.Endpoints {
		fmt.Fprintf(&b, "\n## %s\n\n", code(e.Method+" "+e.Path))
		fmt.Fprintf(&b, "- Seen in %d requests from %d independent sources\n", e.Requests, e.Sources)
		if !e.FirstSeen.IsZero() && !e.LastSeen.IsZero() {
			fmt.Fprintf(&b, "- First seen %s, last seen %s\n", day(e.FirstSeen), day(e.LastSeen))
		}
		if len(e.Statuses) > 0 {
			fmt.Fprintf(&b, "- Answers with status %s\n", strings.Trim(strings.ReplaceAll(fmt.Sprint(e.Statuses), " ", ", "), "[]"))
		}
		if len(e.Fields) == 0 {
			continue
		}
		b.WriteString("\n| Field | In | Type | Allowed | Required | Sensitive | Sources |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, f := range e.Fields {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %d |\n",
				cell(f.Name), cell(f.In), cell(f.Type), limits(f), yesNo(f.Required), yesNo(f.Sensitive), f.Sources)
		}
	}
	return b.Bytes()
}

func limits(f Field) string {
	var parts []string
	num := func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
	add := func(prefix, low, high string) {
		switch {
		case low != "" && high != "":
			parts = append(parts, prefix+low+" to "+high)
		case low != "":
			parts = append(parts, prefix+"at least "+low)
		case high != "":
			parts = append(parts, prefix+"at most "+high)
		}
	}
	var low, high string
	if f.Min != nil {
		low = num(*f.Min)
	}
	if f.Max != nil {
		high = num(*f.Max)
	}
	add("", low, high)
	low, high = "", ""
	if f.MinLength != nil {
		low = strconv.Itoa(*f.MinLength)
	}
	if f.MaxLength != nil {
		high = strconv.Itoa(*f.MaxLength)
	}
	add("length ", low, high)
	return strings.Join(parts, ", ")
}

func day(t time.Time) string { return t.UTC().Format(time.DateOnly) }

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// code returns s as a code span, where Markdown and HTML have no effect.
func code(s string) string {
	var clean strings.Builder
	run, longest := 0, 0
	for _, c := range s {
		if c == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
		if unicode.IsPrint(c) {
			clean.WriteRune(c)
		} else { // control characters, line breaks and text direction marks
			fmt.Fprintf(&clean, "\\u%04x", c)
		}
	}
	fence := strings.Repeat("`", longest+1)
	text := clean.String()
	if text == "" || strings.HasPrefix(text, "`") || strings.HasSuffix(text, "`") {
		text = " " + text + " "
	}
	return fence + text + fence
}

// cell is code for use in a table, where a pipe would end the cell.
func cell(s string) string { return strings.ReplaceAll(code(s), "|", `\|`) }
