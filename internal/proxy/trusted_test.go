package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestTrustedProxiesResolveTheVisitor(t *testing.T) {
	trusted := TrustedProxies{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}
	tests := map[string]struct {
		trusted   TrustedProxies
		peer      string
		forwarded []string
		want      string
	}{
		"nothing is trusted":          {nil, "10.0.0.1:99", []string{"81.2.3.4"}, "10.0.0.1:99"},
		"untrusted peer":              {trusted, "81.2.3.4:99", []string{"6.6.6.6"}, "81.2.3.4:99"},
		"trusted peer":                {trusted, "10.0.0.1:99", []string{"81.2.3.4"}, "81.2.3.4:0"},
		"no header":                   {trusted, "10.0.0.1:99", nil, "10.0.0.1:99"},
		"visitor's claim is ignored":  {trusted, "10.0.0.1:99", []string{"6.6.6.6, 81.2.3.4"}, "81.2.3.4:0"},
		"claims to be a proxy":        {trusted, "10.0.0.1:99", []string{"10.1.1.1, 81.2.3.4"}, "81.2.3.4:0"},
		"claim in its own header":     {trusted, "10.0.0.1:99", []string{"6.6.6.6", "81.2.3.4"}, "81.2.3.4:0"},
		"chain of proxies":            {trusted, "10.0.0.1:99", []string{"6.6.6.6, 81.2.3.4, 10.0.0.3", "10.0.0.2"}, "81.2.3.4:0"},
		"visitor inside the network":  {trusted, "10.0.0.1:99", []string{"10.0.0.9, 10.0.0.2"}, "10.0.0.9:0"},
		"garbage from the visitor":    {trusted, "10.0.0.1:99", []string{"<x>, 81.2.3.4"}, "81.2.3.4:0"},
		"garbage stops the search":    {trusted, "10.0.0.1:99", []string{"6.6.6.6, unknown, 10.0.0.2"}, "10.0.0.2:0"},
		"garbage from the last proxy": {trusted, "10.0.0.1:99", []string{"6.6.6.6, unknown"}, "10.0.0.1:99"},
		"with a port":                 {trusted, "10.0.0.1:99", []string{"81.2.3.4:5678"}, "81.2.3.4:0"},
		"IPv6":                        {trusted, "[fd00::1]:99", []string{"2a00::5"}, "[2a00::5]:0"},
		"IPv6 with a port":            {trusted, "[fd00::1]:99", []string{"[2a00::5]:5678"}, "[2a00::5]:0"},
		"IPv4 written as IPv6":        {trusted, "[::ffff:10.0.0.1]:99", []string{"::ffff:81.2.3.4"}, "81.2.3.4:0"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tt.peer
			for _, v := range tt.forwarded {
				r.Header.Add("X-Forwarded-For", v)
			}
			var got string
			tt.trusted.Resolve(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = r.RemoteAddr
			})).ServeHTTP(httptest.NewRecorder(), r)
			if got != tt.want {
				t.Errorf("RemoteAddr = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestForwardedProtoNeedsATrustedProxy(t *testing.T) {
	trusted := TrustedProxies{netip.MustParsePrefix("10.0.0.0/8")}
	for _, tt := range []struct{ peer, header, want string }{
		{"10.0.0.1:99", "https", "https"},
		{"10.0.0.1:99", "https, http", "http"},
		{"10.0.0.1:99", "WSS", "https"},
		{"10.0.0.1:99", "gopher", ""},
		{"10.0.0.1:99", "", ""},
		{"81.2.3.4:99", "https", ""},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tt.peer
		r.Header.Set("X-Forwarded-Proto", tt.header)
		trusted.Resolve(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if got := ForwardedProto(r); got != tt.want {
				t.Errorf("%s says %q: got %q, want %q", tt.peer, tt.header, got, tt.want)
			}
		})).ServeHTTP(httptest.NewRecorder(), r)
	}
}
