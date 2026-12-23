package blocklist

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T, dir string) *List {
	t.Helper()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func add(t *testing.T, l *List, network string, expires time.Time) Block {
	t.Helper()
	p, err := ParseNetwork(network)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := l.Add(Block{Network: p, ExpiresAt: expires})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func status(l *List, remote string, never ...netip.Prefix) int {
	return visit(l, "shop", "/", remote, never...)
}

func visit(l *List, app, path, remote string, never ...netip.Prefix) int {
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	r := httptest.NewRequest("GET", path, nil)
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	l.Middleware(app, never, slog.New(slog.DiscardHandler), ok).ServeHTTP(w, r)
	return w.Code
}

func TestParseNetwork(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":        "203.0.113.7/32",
		"203.0.113.7/24":     "203.0.113.0/24",
		"::ffff:203.0.113.7": "203.0.113.7/32",
		"2001:db8::1":        "2001:db8::1/128",
		"2001:db8::1/64":     "2001:db8::/64",
		"0.0.0.0/0":          "",
		"10.0.0.0/7":         "",
		"::/0":               "",
		"::ffff:0.0.0.0/96":  "",
		"fe80::1%eth0":       "",
		"example.com":        "",
		"":                   "",
	} {
		p, err := ParseNetwork(in)
		if want == "" && err == nil || want != "" && (err != nil || p.String() != want) {
			t.Errorf("ParseNetwork(%q) = %v, %v; want %q", in, p, err, want)
		}
	}
}

func TestBlockedAddressesAreRefused(t *testing.T) {
	l := open(t, t.TempDir())
	add(t, l, "203.0.113.7", time.Time{})
	add(t, l, "198.51.100.0/24", time.Time{})
	add(t, l, "2001:db8::/64", time.Time{})
	for remote, want := range map[string]int{
		"203.0.113.7:1234":          403,
		"[::ffff:203.0.113.7]:1234": 403,
		"203.0.113.8:1234":          200,
		"198.51.100.200:0":          403,
		"[2001:db8::99]:1":          403,
		"[2001:db8:0:1::]:1":        200,
		"unreadable":                200,
	} {
		if got := status(l, remote); got != want {
			t.Errorf("%s got %d, want %d", remote, got, want)
		}
	}
	if got := status(l, "198.51.100.200:1", netip.MustParsePrefix("198.51.100.192/26")); got != 200 {
		t.Errorf("a trusted proxy in a blocked network got %d", got)
	}
	for _, b := range l.Blocks() {
		if want := map[string]int64{"203.0.113.7/32": 2, "198.51.100.0/24": 1, "2001:db8::/64": 1}[b.Network.String()]; b.Refused != want {
			t.Errorf("%s refused %d requests, want %d", b.Network, b.Refused, want)
		}
	}
}

func TestBlocksEndAndCanBeChanged(t *testing.T) {
	l := open(t, t.TempDir())
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return now }
	first := add(t, l, "203.0.113.7", now.Add(time.Hour))
	// An expired narrow block must not hide a wider one.
	add(t, l, "203.0.113.0/24", now.Add(3*time.Hour))

	again := add(t, l, "203.0.113.7", now.Add(2*time.Hour))
	if again.ID != first.ID || len(l.Blocks()) != 2 {
		t.Errorf("blocking again gave %+v, and %d blocks", again, len(l.Blocks()))
	}
	now = now.Add(2 * time.Hour)
	if status(l, "203.0.113.7:1") != 403 || len(l.Blocks()) != 1 {
		t.Error("the wider block is not in force alone")
	}
	now = now.Add(time.Hour)
	if status(l, "203.0.113.7:1") != 200 || len(l.Blocks()) != 0 {
		t.Error("a block is in force after its end")
	}
	if _, err := l.Remove(first.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing an expired block gave %v", err)
	}
}

func TestBlocksSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir)
	end := time.Now().Add(time.Hour)
	add(t, l, "203.0.113.7", end)
	gone := add(t, l, "203.0.113.8", time.Time{})
	if _, err := l.Remove(gone.ID); err != nil {
		t.Fatal(err)
	}

	l = open(t, dir)
	if status(l, "203.0.113.7:1") != 403 || status(l, "203.0.113.8:1") != 200 {
		t.Error("the blocks are not the same after a restart")
	}
	if b := l.Blocks(); len(b) != 1 || !b[0].ExpiresAt.Equal(end) {
		t.Errorf("blocks = %+v", b)
	}

	// Starting without the blocks would let the blocked in unnoticed.
	if err := os.WriteFile(filepath.Join(dir, "blocks.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Error("a corrupt file was accepted")
	}
}

func TestAFailedSaveChangesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gone")
	l := open(t, dir)
	b := add(t, l, "203.0.113.7", time.Time{})
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.Add(Block{Network: netip.MustParsePrefix("203.0.113.8/32")}); err == nil {
		t.Error("a block that could not be saved was accepted")
	}
	if _, err := l.Remove(b.ID); err == nil {
		t.Error("a removal that could not be saved was accepted")
	}
	if status(l, "203.0.113.7:1") != 403 || status(l, "203.0.113.8:1") != 200 {
		t.Error("the blocks changed")
	}
}
