package appmap

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// WriteMarkdown writes the map for a person to read. It names only addresses
// and fields that are confirmed or that the scanner found, since others may be
// anything a visitor happened to send.
func (m *Map) WriteMarkdown(w io.Writer) error {
	b := bufio.NewWriter(w)
	var known, scanned, relearning []*Endpoint
	learned, unconfirmed := 0, 0
	for _, e := range m.Endpoints {
		if e.State == StateRelearning {
			relearning = append(relearning, e)
		}
		switch {
		case e.Seen.Confirmed || e.State == StateRelearning:
			known = append(known, e)
			if e.State == StateLearned {
				learned++
			}
		case e.Scan != nil:
			scanned = append(scanned, e)
		default:
			unconfirmed++
		}
	}

	fmt.Fprintf(b, "# Map of %s\n\n", plain(m.App))
	if m.UpdatedAt.IsZero() {
		fmt.Fprint(b, "Nothing has been learned yet.\n")
	} else {
		fmt.Fprintf(b, "%s used by visitors, %d of them learned well enough to base rules on. Updated %s.\n",
			plural(len(known), "endpoint"), learned, m.UpdatedAt.UTC().Format("2006-01-02 15:04 UTC"))
	}
	if unconfirmed > 0 {
		fmt.Fprintf(b, "\nAnother %s seen from too few visitors to be shown.\n", plural(unconfirmed, "endpoint"))
	}
	if len(m.Skipped) > 0 {
		var total int64
		var reasons []string
		for _, k := range byCount(m.Skipped) {
			total += m.Skipped[k]
			reasons = append(reasons, fmt.Sprintf("%s (%d)", k, m.Skipped[k]))
		}
		fmt.Fprintf(b, "\nNot learned from: %s. Reasons: %s.\n", plural(int(total), "request"), strings.Join(reasons, ", "))
	}

	if len(relearning) > 0 {
		fmt.Fprint(b, "\n## Being learned again after an app update\n\n")
		for _, e := range relearning {
			fmt.Fprintf(b, "- %s, since %s\n", code(e.Method+" "+e.Path), e.LearningSince.UTC().Format("2006-01-02 15:04 UTC"))
		}
	}
	if len(scanned) > 0 {
		fmt.Fprint(b, "\n## Found by the scanner, not used by visitors\n\n")
		for _, e := range scanned {
			fmt.Fprintf(b, "- %s%s\n", code(e.Method+" "+e.Path), describeFinding(e.Scan))
		}
	}
	folders := map[string][]*Endpoint{}
	for _, e := range known {
		s := "/"
		if segs := splitTemplate(e.Path); len(segs) > 1 || slices.ContainsFunc(known, func(o *Endpoint) bool {
			return len(segs) == 1 && strings.HasPrefix(o.Path, e.Path+"/")
		}) {
			s += segs[0]
		}
		folders[s] = append(folders[s], e)
	}
	for _, s := range slices.Sorted(maps.Keys(folders)) {
		fmt.Fprintf(b, "\n## %s\n", code(s))
		for _, e := range folders[s] {
			e.writeMarkdown(b)
		}
	}
	return b.Flush()
}

func (e *Endpoint) writeMarkdown(b *bufio.Writer) {
	fmt.Fprintf(b, "\n### %s\n\n", code(e.Method+" "+e.Path))
	if e.Seen.Count == 0 {
		fmt.Fprint(b, "No visitors since the app was updated.\n")
		return
	}
	state := ""
	if e.State != StateLearned {
		state = " Still learning."
	}
	atLeast := ""
	if e.Seen.Sources >= maxSources {
		atLeast = "at least "
	}
	fmt.Fprintf(b, "%s from %s%s since %s.%s\n", plural(int(e.Seen.Count), "accepted request"), atLeast,
		plural(e.Seen.Sources, "source"), e.LearningSince.UTC().Format("2006-01-02"), state)
	if e.Scan != nil {
		fmt.Fprintf(b, "\nAlso found by the scanner%s.\n", describeFinding(e.Scan))
	}

	fmt.Fprintf(b, "\n- **Answers:** %s", shares(e.Behaviour.Statuses))
	if len(e.Behaviour.ResponseTypes) > 0 {
		fmt.Fprintf(b, " as %s", shares(e.Behaviour.ResponseTypes))
	}
	fmt.Fprintf(b, ", in %.0f ms on average\n", e.Behaviour.AvgMillis)
	if to := confirmedNames(e.Behaviour.Redirects); len(to) > 0 {
		fmt.Fprintf(b, "- **Redirects to:** %s\n", strings.Join(to, ", "))
	}
	fmt.Fprintf(b, "- **Credentials:** %s\n", shares(e.Behaviour.Credentials))
	if types := confirmedNames(e.Behaviour.RequestTypes); len(types) > 0 {
		fmt.Fprintf(b, "- **Takes:** %s", strings.Join(types, ", "))
		if e.Behaviour.MaxBody.Confirmed {
			fmt.Fprintf(b, ", up to %.0f bytes", e.Behaviour.MaxBody.Value)
		}
		fmt.Fprintln(b)
	}

	fields := slices.Clone(e.Fields)
	order := []Location{InPath, InQuery, InForm, InJSON, InCookie}
	slices.SortStableFunc(fields, func(x, y *Field) int {
		return cmp.Or(cmp.Compare(slices.Index(order, x.Location), slices.Index(order, y.Location)), cmp.Compare(x.Name, y.Name))
	})
	unconfirmed := 0
	header := false
	for _, f := range fields {
		if !f.Seen.Confirmed {
			unconfirmed++
			continue
		}
		if !header {
			header = true
			fmt.Fprint(b, "\n| Field | Where | Sent | Looks like | Values |\n| --- | --- | --- | --- | --- |\n")
		}
		name := code(f.Name)
		if f.Location == InPath {
			if i, _ := strconv.Atoi(f.Name); i >= 1 && i <= len(splitTemplate(e.Path)) {
				name = fmt.Sprintf("%s, part %d", code(splitTemplate(e.Path)[i-1]), i)
			}
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s |\n", name, f.Location, sent(f.Seen.Count, e.Seen.Count), f.looks(), f.valuesText())
	}
	if unconfirmed > 0 {
		fmt.Fprintf(b, "\nAnother %s seen from too few visitors to be shown.\n", plural(unconfirmed, "field"))
	}
}

func describeFinding(f *Finding) string {
	var parts []string
	if f.Label != "" {
		parts = append(parts, plain(f.Label))
	}
	if f.Title != "" {
		parts = append(parts, "titled "+code(f.Title))
	}
	parts = append(parts, fmt.Sprintf("answers %d", f.Status))
	return ": " + strings.Join(parts, ", ")
}

func (f *Field) looks() string {
	var ks []string
	for _, k := range f.ConfirmedKinds() {
		ks = append(ks, string(k))
	}
	s := cmp.Or(strings.Join(ks, " or "), "varies")
	numeric := slices.Contains(ks, string(KindInteger)) || slices.Contains(ks, string(KindDecimal))
	switch {
	case numeric && f.Lowest.Confirmed && f.Lowest.Value == f.Highest.Value:
		s += ", " + number(f.Lowest.Value)
	case numeric && f.Lowest.Confirmed && f.Highest.Confirmed:
		s += fmt.Sprintf(", %s to %s", number(f.Lowest.Value), number(f.Highest.Value))
	case f.MaxLength.Confirmed && f.MaxLength.Value > 0 && !numeric:
		s += fmt.Sprintf(", up to %.0f bytes", f.MaxLength.Value)
	}
	if f.Repeated {
		s += ", may repeat"
	}
	return s
}

func number(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

func (f *Field) valuesText() string {
	if f.Sensitive {
		return "masked"
	}
	values := slices.SortedStableFunc(slices.Values(f.Values), func(a, b *Value) int {
		return cmp.Or(cmp.Compare(b.Seen.Count, a.Seen.Count), cmp.Compare(a.Value, b.Value))
	})
	var vs []string
	for _, v := range values {
		if v.Seen.Confirmed {
			vs = append(vs, code(v.Value))
		}
	}
	switch {
	case len(vs) == 0:
		return ""
	case f.ValuesPartial || len(vs) < len(f.Values):
		return "such as " + strings.Join(vs, ", ")
	}
	return "only " + strings.Join(vs, ", ")
}

func sent(n, of int64) string {
	if n >= of {
		return "always"
	}
	return percent(n, of)
}

func percent(n, of int64) string {
	switch p := float64(n) * 100 / float64(of); {
	case p < 1:
		return "under 1%"
	case p > 99 && n < of:
		return "over 99%"
	default:
		return fmt.Sprintf("%.0f%%", p)
	}
}

func shares[K cmp.Ordered](m map[K]int64) string {
	var total int64
	for _, n := range m {
		total += n
	}
	var parts []string
	for _, k := range byCount(m) {
		s := plain(fmt.Sprint(k))
		if len(m) > 1 {
			s += " (" + percent(m[k], total) + ")"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ", ")
}

func byCount[K cmp.Ordered](m map[K]int64) []K {
	return slices.SortedFunc(maps.Keys(m), func(a, b K) int { return cmp.Or(cmp.Compare(m[b], m[a]), cmp.Compare(a, b)) })
}

func confirmedNames(m map[string]*Evidence) []string {
	var names []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if m[k].Confirmed {
			names = append(names, code(k))
		}
	}
	return names
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// code quotes text that may come from a visitor or from the app, so that it
// can't become markup or break a table.
func code(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '`':
			return '\''
		case r == '|':
			return '¦'
		case !unicode.IsPrint(r):
			return '�'
		}
		return r
	}, s)
	return "`" + cmp.Or(strings.TrimSpace(s), " ") + "`"
}

// plain leaves text unquoted when it only has harmless characters.
func plain(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" .,-/+", r)
	}) {
		return code(s)
	}
	return s
}
