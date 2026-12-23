package adminapi

import (
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/clbi/SelfImprovingWAF/internal/blocklist"
	"github.com/clbi/SelfImprovingWAF/internal/events"
)

func TestEventsEndpoint(t *testing.T) {
	fx := setup(t, Config{})
	want(t, fx.do("GET", "/v1/events?app=shop&limit=5", ""), 200, "")
	want(t, fx.do("GET", "/v1/events?app=nope", ""), 404, "unknown_app")
	want(t, fx.do("GET", "/v1/events?limit=0", ""), 400, "invalid_query")
	want(t, fx.do("GET", "/v1/events?cursor=!", ""), 400, "invalid_query")
	want(t, fx.do("POST", "/v1/events", ""), 405, "method_not_allowed")
}

func TestClientsHaveTheAccessTheyWereGiven(t *testing.T) {
	token := func(c string) string { return strings.Repeat(c, minTokenLength) }
	fx := setup(t, Config{Listen: ":9180", Token: token("o"), Clients: []Client{
		{Name: "dashboard", Token: token("r"), Access: AccessRead},
		{Name: "automation", Token: token("p"), Access: AccessOperate},
		{Name: "deployer", Token: token("f"), Access: AccessFull},
	}})
	for _, tt := range []struct {
		need                 Access
		method, target, body string
	}{
		{AccessRead, "GET", "/v1/status", ""},
		{AccessRead, "GET", "/v1/events", ""},
		{AccessFull, "GET", "/v1/config", ""},
		{AccessRead, "POST", "/v1/apps/shop/rules/r2/replay", ""},
		{AccessOperate, "POST", "/v1/apps/shop/rules/r2/approve", ""},
		{AccessOperate, "POST", "/v1/apps/shop/rules/r2/reject", ""},
		{AccessOperate, "POST", "/v1/apps/shop/rules/r2/retire", ""},
		{AccessOperate, "POST", "/v1/apps/shop/rules/approve", ""},
		{AccessOperate, "POST", "/v1/apps/shop/rules/reject", ""},
		{AccessRead, "GET", "/v1/blocks", ""},
		{AccessOperate, "POST", "/v1/blocks", ""},
		{AccessOperate, "DELETE", "/v1/blocks/x", ""},
		{AccessOperate, "POST", "/v1/apps/shop/scan", ""},
		{AccessOperate, "POST", "/v1/apps/shop/deployed", ""},
		{AccessFull, "DELETE", "/v1/apps/shop/examples", ""},
		{AccessFull, "PUT", "/v1/config", ""},
	} {
		for tok, has := range map[string]Access{"r": AccessRead, "p": AccessOperate, "f": AccessFull, "o": AccessFull} {
			w := fx.do(tt.method, tt.target, tt.body, "Authorization", "Bearer "+token(tok))
			if refused := w.Code == http.StatusForbidden; refused == has.includes(tt.need) {
				t.Errorf("%s %s with %s access gave %d %s", tt.method, tt.target, has, w.Code, w.Body)
			}
		}
	}
	want(t, fx.do("GET", "/v1/status", ""), 401, "unauthorized")

	fx.log.Reset()
	want(t, fx.do("POST", "/v1/apps/shop/scan", "", "Authorization", "Bearer "+token("p")), 202, "")
	if !strings.Contains(fx.log.String(), "by=automation") {
		t.Errorf("the log does not say who made the change: %s", &fx.log)
	}
}

func TestClientsAreChecked(t *testing.T) {
	token := strings.Repeat("a", minTokenLength)
	good := Client{Name: "a", Token: token, Access: AccessRead}
	for name, cfg := range map[string]Config{
		"short token":   {Clients: []Client{{Name: "a", Token: "short", Access: AccessRead}}},
		"no access":     {Clients: []Client{{Name: "a", Token: token}}},
		"no name":       {Clients: []Client{{Token: token, Access: AccessRead}}},
		"same name":     {Clients: []Client{good, {Name: "a", Token: token + "b", Access: AccessRead}}},
		"same token":    {Clients: []Client{good, {Name: "b", Token: token, Access: AccessFull}}},
		"owner's token": {Token: token, Clients: []Client{good}},
	} {
		if _, err := New(cfg, depsOf(t, &fake{}, &ConfigFile{}), slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%s was accepted", name)
		} else if strings.Contains(err.Error(), token) {
			t.Errorf("%s: the error contains the token", name)
		}
	}

	// A client is enough to require a token, also on loopback.
	fx := setup(t, Config{Clients: []Client{good}})
	want(t, fx.do("GET", "/v1/status", ""), 401, "unauthorized")
}

func TestFailedLoginsAndBlocksAreEvents(t *testing.T) {
	token := strings.Repeat("a", minTokenLength)
	fx := setup(t, Config{Token: token})
	for range 5 {
		want(t, fx.do("GET", "/v1/status", "", "Authorization", "Bearer wrong"), 401, "unauthorized")
	}
	auth := []string{"Authorization", "Bearer " + token}
	w := fx.do("POST", "/v1/blocks", `{"address":"203.0.113.7","reason":"alert 17","expires_at":"2999-01-01T00:00:00Z"}`, auth...)
	want(t, w, 201, "")
	want(t, fx.do("DELETE", "/v1/blocks/"+decode[blocklist.Block](t, w).ID, "", auth...), 200, "")

	got := decode[events.Page](t, fx.do("GET", "/v1/events", "", auth...)).Items
	if len(got) != 3 || got[0].Type != events.LoginFailed || got[0].ClientIP != "192.0.2.1" ||
		got[1].Type != events.BlockAdded || got[1].Target != "203.0.113.7/32" || got[1].By != OwnerName ||
		got[1].Message != "alert 17" || got[1].ExpiresAt == nil || got[2].Type != events.BlockRemoved {
		t.Errorf("events = %+v", got)
	}
}
