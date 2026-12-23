package adminapi

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func ids(p eventPage) string {
	var out []string
	for _, e := range p.Items {
		out = append(out, e.ID)
	}
	return strings.Join(out, " ")
}

func TestEventLogFollowsTheCursor(t *testing.T) {
	l := newEventLog(3)
	add := func(numbers ...int) {
		for _, n := range numbers {
			l.Add(Event{ID: strconv.Itoa(n), App: []string{"even", "odd"}[n%2]})
		}
	}
	read := func(cursor, app string, limit int, wantIDs string, more, missed bool) string {
		t.Helper()
		p, err := l.after(cursor, app, limit)
		if err != nil {
			t.Fatal(err)
		}
		if ids(p) != wantIDs || p.More != more || p.Missed != missed {
			t.Errorf("got %q more=%v missed=%v, want %q %v %v", ids(p), p.More, p.Missed, wantIDs, more, missed)
		}
		return p.NextCursor
	}

	start := read("", "", 10, "", false, false)
	add(1, 2)
	c := read(start, "", 1, "1", true, false)
	c = read(c, "", 1, "2", false, false)
	c = read(c, "", 1, "", false, false)
	add(3, 4, 5)
	read(c, "", 10, "3 4 5", false, false) // full, but nothing is lost
	read(start, "", 10, "3 4 5", false, true)
	read("", "even", 10, "4", false, false)

	// A cursor from before a restart starts over instead of skipping events.
	old := c
	l = newEventLog(3)
	add(6)
	read(old, "", 10, "6", false, true)
	if _, err := l.after("!", "", 1); err == nil {
		t.Error("a malformed cursor was accepted")
	}
}

func TestEventsHaveALimitedSize(t *testing.T) {
	l := newEventLog(1)
	long := strings.Repeat("x", 100_000)
	many := make([]string, 1000)
	for i := range many {
		many[i] = long
	}
	l.Add(Event{ID: long, Client: long, Method: long, Path: long, Rules: many, Fields: many})
	e := l.ring[0]
	if len(e.Path) != maxEventText || len(e.Method) != maxEventText || len(e.Fields) != maxEventList || len(e.Fields[0]) != maxEventText {
		t.Error("the event was not shortened")
	}
}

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
