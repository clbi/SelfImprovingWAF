package proxy

import (
	"context"
	"net/http"
	"net/netip"
)

type peerKey struct{}

// withPeer remembers who the connection comes from, before RemoteAddr is
// replaced with the visitor's address.
func withPeer(ctx context.Context, peer netip.Addr) context.Context {
	return context.WithValue(ctx, peerKey{}, peer)
}

// OnlyFrom refuses requests on connections from outside networks. A proxy in
// front of the WAF is judged by its own address, not by the visitor's, so that
// an app can be closed to everyone who does not go through that proxy.
func OnlyFrom(networks []netip.Prefix, next http.Handler) http.Handler {
	allowed := TrustedProxies(networks)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, ok := r.Context().Value(peerKey{}).(netip.Addr)
		if !ok {
			addr, err := netip.ParseAddrPort(r.RemoteAddr)
			if err != nil {
				http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
				return
			}
			peer = addr.Addr()
		}
		if !allowed.contains(peer) {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
