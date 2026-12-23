package adminapi

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/blocklist"
)

func TestBlocks(t *testing.T) {
	fx := setup(t, Config{})
	end := time.Now().Add(time.Hour).Format(time.RFC3339)
	w := fx.do("POST", "/v1/blocks", `{"address":"203.0.113.7","reason":"scanning","expires_at":"`+end+`"}`)
	want(t, w, 201, "")
	b := decode[blocklist.Block](t, w)
	if b.Network.String() != "203.0.113.7/32" || b.Reason != "scanning" || b.CreatedBy != LocalName || b.ExpiresAt.IsZero() {
		t.Errorf("block = %+v", b)
	}
	w = fx.do("POST", "/v1/blocks", `{"address":"203.0.113.7"}`)
	want(t, w, 200, "")
	if again := decode[blocklist.Block](t, w); again.ID != b.ID || !again.ExpiresAt.IsZero() {
		t.Errorf("blocking again gave %+v", again)
	}
	if !strings.Contains(fx.log.String(), "action=block.add") || !strings.Contains(fx.log.String(), "target=203.0.113.7/32") {
		t.Errorf("the change is not in the log: %s", &fx.log)
	}

	for body, code := range map[string]string{
		``:                        "invalid_body",
		`{"address":"0.0.0.0/0"}`: "invalid_body",
		`{"address":"203.0.113.9","expires_at":"2020-01-01T00:00:00Z"}`:                       "invalid_body",
		`{"address":"203.0.113.9","expires":"2099-01-01T00:00:00Z"}`:                          "invalid_body",
		`{"address":"203.0.113.9","reason":"` + strings.Repeat("x", maxReasonLength+1) + `"}`: "invalid_body",
	} {
		want(t, fx.do("POST", "/v1/blocks", body), 400, code)
	}
	for _, network := range []string{"192.0.2.10", "192.0.2.0/24"} {
		want(t, fx.do("POST", "/v1/blocks", `{"address":"`+network+`"}`), 409, "trusted_proxy")
	}

	list := decode[page[blocklist.Block]](t, fx.do("GET", "/v1/blocks", ""))
	if len(list.Items) != 1 || list.Items[0].ID != b.ID {
		t.Errorf("blocks = %+v", list)
	}
	want(t, fx.do("DELETE", "/v1/blocks/"+b.ID, ""), 200, "")
	want(t, fx.do("DELETE", "/v1/blocks/"+b.ID, ""), 404, "not_found")
}

func TestPathBlocks(t *testing.T) {
	fx := setup(t, Config{})
	w := fx.do("POST", "/v1/blocks", `{"path_prefix":"/.ENV","app":"shop","reason":"alert 17"}`)
	want(t, w, 201, "")
	b := decode[blocklist.Block](t, w)
	if b.PathPrefix != "/.env" || b.App != "shop" || strings.Contains(w.Body.String(), "network") {
		t.Errorf("block = %s", w.Body)
	}
	want(t, fx.do("POST", "/v1/blocks", `{"path_prefix":"/.env","app":"shop"}`), 200, "")
	w = fx.do("POST", "/v1/blocks", `{"path_prefix":"/.env"}`)
	want(t, w, 201, "") // for all apps, which is another block
	if decode[blocklist.Block](t, w).ID == b.ID {
		t.Error("blocks for one app and for all have the same ID")
	}
	happened := fx.do("GET", "/v1/events", "").Body.String()
	if !strings.Contains(happened, `"app":"shop"`) || !strings.Contains(happened, `"target":"/.env"`) {
		t.Errorf("events = %s", happened)
	}

	for _, body := range []string{
		`{"path_prefix":"/"}`,
		`{"path_prefix":"/.env","address":"203.0.113.9"}`,
		`{"address":"203.0.113.9","app":"shop"}`,
		`{"address":"203.0.113.9","force":true}`,
	} {
		want(t, fx.do("POST", "/v1/blocks", body), 400, "invalid_body")
	}
	want(t, fx.do("POST", "/v1/blocks", `{"path_prefix":"/.git","app":"nope"}`), 404, "unknown_app")
	want(t, fx.do("POST", "/v1/blocks", `{"path_prefix":"/Ord"}`), 409, "path_in_use")
	want(t, fx.do("POST", "/v1/blocks", `{"path_prefix":"/orders/","app":"shop"}`), 409, "path_in_use")
	want(t, fx.do("POST", "/v1/blocks", `{"path_prefix":"/orders","force":true}`), 201, "")
	want(t, fx.do("DELETE", "/v1/blocks/"+b.ID, ""), 200, "")
}

var testProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")}
