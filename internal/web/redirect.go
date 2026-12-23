package web

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Redirect sends matching requests to another address.
type Redirect struct {
	// Path is an exact path such as "/old", or a prefix such as "/old/*".
	// "/*" matches everything.
	Path string

	// To is a path or an http(s) URL. These placeholders can be used:
	//
	//	{host}   the requested host, without port
	//	{path}   the requested path
	//	{uri}    the requested path and query
	//	{query}  the query, without the question mark
	//	{rest}   what * matched in Path
	//
	// The query is only kept when {uri} or {query} is used.
	To string

	// Status is 301, 302, 303, 307 or 308. Zero means 302, because
	// browsers remember permanent redirects.
	Status int
}

// Redirects is a list of redirects where the first match wins.
type Redirects struct{ rules []Redirect }

// NewRedirects validates the rules.
func NewRedirects(rules []Redirect) (*Redirects, error) {
	out := make([]Redirect, len(rules))
	for i, rule := range rules {
		if err := rule.validate(); err != nil {
			return nil, fmt.Errorf("web: redirect %q: %w", rule.Path, err)
		}
		if rule.Status == 0 {
			rule.Status = http.StatusFound
		}
		out[i] = rule
	}
	return &Redirects{out}, nil
}

func (r Redirect) validate() error {
	prefix, wildcard := strings.CutSuffix(r.Path, "/*")
	if !strings.HasPrefix(r.Path, "/") || strings.Contains(prefix, "*") {
		return fmt.Errorf("the path must start with / and can only have * as its last part")
	}
	switch r.Status {
	case 0, 301, 302, 303, 307, 308:
	default:
		return fmt.Errorf("status %d is not a redirect", r.Status)
	}
	if strings.Contains(r.To, "{rest}") && !wildcard {
		return fmt.Errorf("{rest} needs a path that ends with /*")
	}

	// The visitor controls the placeholders, so none of them except {host}
	// may take part in deciding which host the browser ends up on.
	target := r.To
	if strings.HasPrefix(target, "{path}") || strings.HasPrefix(target, "{uri}") {
		target = "/" + target
	}
	if scheme, rest, ok := strings.Cut(target, "://"); ok && !strings.HasPrefix(target, "/") {
		if scheme != "http" && scheme != "https" {
			return fmt.Errorf("the target must be a path or an http(s) URL")
		}
		host := rest
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			host = rest[:i]
		}
		// {path} and {uri} always start with a slash and so end the host.
		for _, p := range []string{"{path}", "{uri}"} {
			host, _, _ = strings.Cut(host, p)
		}
		host = strings.ReplaceAll(host, "{host}", "host")
		if host == "" || strings.ContainsAny(host, "{}@\\") {
			return fmt.Errorf("the target needs a / between the host and {rest} or {query}")
		}
	} else if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.HasPrefix(target, "/\\") {
		return fmt.Errorf("the target must be a path or an http(s) URL")
	}

	plain := placeholders("host", "/", "", "").Replace(r.To)
	if strings.ContainsAny(plain, "{}") {
		return fmt.Errorf("unknown placeholder in %q", r.To)
	}
	if _, err := url.Parse(plain); err != nil || !validValue(plain) {
		return fmt.Errorf("invalid target %q", r.To)
	}
	return nil
}

func placeholders(host, path, query, rest string) *strings.Replacer {
	uri := path
	if query != "" {
		uri += "?" + query
	}
	return strings.NewReplacer("{host}", host, "{path}", path, "{uri}", uri, "{query}", query, "{rest}", rest)
}

// Wrap answers requests that match a redirect and passes on the others.
func (rs *Redirects) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, rule := range rs.rules {
			if to, ok := rule.target(r); ok {
				w.Header().Set("Location", to)
				w.WriteHeader(rule.Status)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (r Redirect) target(req *http.Request) (string, bool) {
	rest := ""
	if prefix, ok := strings.CutSuffix(r.Path, "/*"); ok {
		tail, ok := strings.CutPrefix(req.URL.Path, prefix)
		if !ok || (tail != "" && tail[0] != '/') {
			return "", false
		}
		rest = (&url.URL{Path: strings.TrimLeft(tail, "/")}).EscapedPath()
	} else if req.URL.Path != r.Path {
		return "", false
	}

	path := "/" + strings.TrimLeft(req.URL.EscapedPath(), "/")
	host := req.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
		if strings.Contains(h, ":") {
			host = "[" + h + "]"
		}
	}
	to := placeholders(host, path, cleanQuery(req.URL.RawQuery), rest).Replace(r.To)
	if strings.HasPrefix(to, "/") {
		// Browsers read "//name" as another host.
		to = "/" + strings.TrimLeft(to, "/")
	}
	return to, true
}

// cleanQuery escapes the few bytes that Go accepts in a request's query but
// that do not belong in a Location header.
func cleanQuery(q string) string {
	var b strings.Builder
	for i := 0; i < len(q); i++ {
		if c := q[i]; c <= ' ' || c >= 0x7f || c == '"' || c == '<' || c == '>' || c == '\\' {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
