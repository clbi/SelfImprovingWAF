package proxy

import (
	"net/http"
	"net/netip"
	"strings"
)

// visitorHeaders are the headers, besides X-Forwarded-For, that proxies and
// CDNs use for the visitor's address and that apps may believe.
var visitorHeaders = map[string]bool{
	"cf-connecting-ip":         true,
	"cf-connecting-ipv6":       true,
	"client-ip":                true,
	"do-connecting-ip":         true,
	"fastly-client-ip":         true,
	"fly-client-ip":            true,
	"forwarded-for":            true,
	"true-client-ip":           true,
	"x-appengine-user-ip":      true,
	"x-azure-clientip":         true,
	"x-client-ip":              true,
	"x-cluster-client-ip":      true,
	"x-envoy-external-address": true,
	"x-original-forwarded-for": true,
	"x-real-ip":                true,
}

// VisitorHeaders overwrites every header that claims to hold the visitor's
// address with the one in RemoteAddr. That is done for trusted proxies too,
// since a proxy that sets one of them may pass on the others from the visitor.
// Place it inside TrustedProxies.Resolve, and outside the app's own header
// changes.
func VisitorHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var claims []string
		for name := range r.Header {
			// Apps that get headers as CGI variables cannot tell X_Real_IP from
			// X-Real-IP.
			if visitorHeaders[strings.ToLower(strings.ReplaceAll(name, "_", "-"))] {
				claims = append(claims, name)
			}
		}
		if len(claims) > 0 {
			r2 := *r
			r2.Header = r.Header.Clone()
			peer, err := netip.ParseAddrPort(r.RemoteAddr)
			for _, name := range claims {
				if err != nil || strings.Contains(name, "_") {
					delete(r2.Header, name)
				} else {
					r2.Header[name] = []string{peer.Addr().Unmap().String()}
				}
			}
			r = &r2
		}
		next.ServeHTTP(w, r)
	})
}
