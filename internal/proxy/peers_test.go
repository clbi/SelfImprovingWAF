package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestOnlyFromJudgesTheConnection(t *testing.T) {
	cdn, lan := netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("10.0.0.0/8")
	h := TrustedProxies{cdn}.Resolve(OnlyFrom([]netip.Prefix{cdn, lan},
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(r.RemoteAddr)) })))
	for _, tt := range []struct {
		name, peer, forwarded string
		status                int
	}{
		{"through the proxy", "192.0.2.1:1", "203.0.113.9", 200},
		{"internal", "10.1.2.3:1", "", 200},
		{"mapped internal", "[::ffff:10.1.2.3]:1", "", 200},
		{"directly", "203.0.113.9:1", "", 403},
		{"directly, claiming to be the proxy", "203.0.113.9:1", "192.0.2.1", 403},
		{"directly, claiming to be internal", "203.0.113.9:1", "10.1.2.3", 403},
		{"unreadable", "?", "", 403},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tt.peer
		if tt.forwarded != "" {
			r.Header.Set("X-Forwarded-For", tt.forwarded)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tt.status {
			t.Errorf("%s: status %d, want %d", tt.name, w.Code, tt.status)
		}
	}
}
