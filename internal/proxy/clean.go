package proxy

import (
	"net/http"
	"net/textproto"
	"strings"
)

// Clean removes what a visitor can send to make the app see another request
// than the one the WAF inspects. Place it outside everything that looks at or
// changes the headers.
func Clean(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r2 := *r
		r2.Header = r.Header.Clone()
		cleanConnection(r2.Header)
		for name := range r2.Header {
			if misleading(name) {
				delete(r2.Header, name)
			}
		}
		next.ServeHTTP(w, &r2)
	})
}

// cleanConnection removes the headers that Connection names, as the proxy would
// do later. Doing it first means that everything sees the same headers, and that
// a visitor cannot name a header that the WAF adds. Of the protocols that a
// connection can switch to only WebSocket is let through: inside HTTP/2 (h2c)
// a visitor could send requests that nothing inspects.
func cleanConnection(h http.Header) {
	upgrade := h.Values("Upgrade")
	websocket := len(upgrade) == 1 && strings.EqualFold(strings.TrimSpace(upgrade[0]), "websocket")
	var keep []string
	for _, line := range h.Values("Connection") {
		for token := range strings.SplitSeq(line, ",") {
			token = strings.ToLower(textproto.TrimString(token))
			switch token {
			case "":
			case "close", "keep-alive":
				keep = append(keep, token)
			case "upgrade":
				if websocket {
					keep = append(keep, token)
				}
			default:
				h.Del(token)
			}
		}
	}
	h.Del("Http2-Settings")
	if !websocket {
		h.Del("Upgrade")
	}
	h.Del("Connection")
	if len(keep) > 0 {
		h.Set("Connection", strings.Join(keep, ", "))
	}
}

// misleading reports whether a header replaces the address of the request in
// some frameworks, or is another spelling of one that says who the visitor is.
// Apps that get headers as CGI variables cannot tell X_Forwarded_For from
// X-Forwarded-For.
func misleading(name string) bool {
	dashed := strings.ToLower(strings.ReplaceAll(name, "_", "-"))
	switch dashed {
	case "x-original-url", "x-rewrite-url":
		return true
	case "forwarded", "x-real-ip":
		return strings.Contains(name, "_")
	}
	return strings.Contains(name, "_") && strings.HasPrefix(dashed, "x-forwarded")
}

// StayBelow refuses paths that lead upwards. It is for upstreams that have a
// path of their own, which the request must not get out of.
func StayBelow(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, seg := range strings.FieldsFunc(r.URL.Path, func(c rune) bool { return c == '/' || c == '\\' }) {
			if seg, _, _ = strings.Cut(seg, ";"); seg == ".." {
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
