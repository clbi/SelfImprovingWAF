package proxy

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// TrustedProxies are the networks of the proxies in front of the WAF. What they
// say about a visitor is believed. The same headers from anyone else are
// ignored, because a visitor could otherwise pose as many independent ones and
// steer what is learned, or as someone on an internal network.
type TrustedProxies []netip.Prefix

type forwardedProtoKey struct{}

// Resolve sets RemoteAddr to the visitor's address before calling next, and
// remembers the scheme that the visitor used. Everything that looks at the
// visitor must be inside it.
func (t TrustedProxies) Resolve(next http.Handler) http.Handler {
	if len(t) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !t.contains(peer.Addr()) {
			next.ServeHTTP(w, r)
			return
		}
		ctx := withPeer(r.Context(), peer.Addr())
		if proto := forwardedProto(r.Header); proto != "" {
			ctx = context.WithValue(ctx, forwardedProtoKey{}, proto)
		}
		r = r.WithContext(ctx) // a copy, so the server's request is untouched
		if visitor, ok := t.visitor(r.Header); ok {
			// The visitor's port is not known.
			r.RemoteAddr = netip.AddrPortFrom(visitor, 0).String()
		}
		next.ServeHTTP(w, r)
	})
}

// ForwardedProto returns the scheme that a trusted proxy says the visitor used,
// http or https, or an empty string if none has said.
func ForwardedProto(r *http.Request) string {
	proto, _ := r.Context().Value(forwardedProtoKey{}).(string)
	return proto
}

func (t TrustedProxies) contains(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	for _, p := range t {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// visitor reads X-Forwarded-For from the end. Each proxy adds the address it
// was called from last, so the first address that is not a trusted proxy is the
// visitor, and everything before it is only the visitor's own claim.
func (t TrustedProxies) visitor(h http.Header) (addr netip.Addr, ok bool) {
	hops := strings.Split(strings.Join(h.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, valid := parseHop(hops[i])
		if !valid {
			break
		}
		addr, ok = hop, true
		if !t.contains(hop) {
			break
		}
	}
	return addr, ok
}

// parseHop reads an address that may have a port, which some proxies add.
func parseHop(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	return addr.Unmap().WithZone(""), err == nil
}

// forwardedProto uses the last value, which the nearest proxy wrote.
func forwardedProto(h http.Header) string {
	values := strings.Split(strings.Join(h.Values("X-Forwarded-Proto"), ","), ",")
	switch strings.ToLower(strings.TrimSpace(values[len(values)-1])) {
	case "https", "wss":
		return "https"
	case "http", "ws":
		return "http"
	}
	return ""
}
