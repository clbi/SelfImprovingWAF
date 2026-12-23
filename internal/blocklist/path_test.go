package blocklist

import (
	"strings"
	"testing"
	"time"
)

func addPath(t *testing.T, l *List, app, prefix string, expires time.Time) Block {
	t.Helper()
	p, err := ParsePathPrefix(prefix)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := l.Add(Block{PathPrefix: p, App: app, ExpiresAt: expires})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParsePathPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"/.env": "/.env", "/WP-Admin/": "/wp-admin/", "/a/b/c": "/a/b/c", "/Åsa": "/åsa",
		"": "", "/": "", "//": "", "/ab": "", "/a/b": "", ".env": "", "/a//bcd": "", "/../etc": "", "/./etc": "",
		"/%2eenv": "", "/.env?x": "", `/a\\bcd`: "", "/abc;d": "", "/abc\n": "", "/abc\xff": "",
		"/" + strings.Repeat("a", maxPrefixLength): "",
	} {
		got, err := ParsePathPrefix(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("ParsePathPrefix(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestBlockedPathsAreRefused(t *testing.T) {
	l := open(t, t.TempDir())
	addPath(t, l, "", "/.env", time.Time{})
	addPath(t, l, "", "/app/admin/", time.Time{})
	for path, want := range map[string]int{
		"/.env":            403,
		"/.env.local?x=1":  403,
		"/.ENV":            403,
		"/%2eenv":          403,
		"/%2EE%6ev":        403,
		"/%252eenv":        403,
		"/%25252eenv":      403,
		"/%252eenv%25zz":   403,
		"//.env":           403,
		"/./.env":          403,
		"/;x=1/.env":       403,
		"/.env;x=1":        403,
		"/x/../.env":       403,
		"/x/..;/.env":      403,
		"/x/%2e%2e/.env":   403,
		"/x%2f..%2f.env":   403,
		"/x%5c..%5c.env":   403,
		"/%2f.env":         403,
		"/%5c.env":         403,
		"/.env/../x":       403,
		"/a%2fb/../%2eenv": 403, // follows .. first, and decodes then
		"/app/admin/x":     403,
		"/app/Admin//":     403,
		"/app/admin/.":     403,
		"/app./admin%20/x": 403, // Windows
		// Whether an empty segment counts when .. is followed.
		"/app//../admin/x":      403,
		"/app/x//../admin/x":    403,
		"/app/x//../../admin/x": 403,
		"/app/..;/../admin/x":   403,

		"/":                                  200,
		"/app/admin":                         200,
		"/app/administration":                200,
		"/env":                               200,
		"/x/.env":                            200,
		"/sale/50%25":                        200,
		"/?path=/.env":                       200,
		"/go/https%3A%2F%2Fa.test%2Fb%2520c": 200,

		// Nobody can tell where this leads.
		"/b%252e%252e/%25252e.%3b%2fb//;%252f//..;b..;%2f%25252f%25252f%252fb//%253b%252fa//../a%25252f..%253b": 403,
		"/" + strings.Repeat("a", maxPath): 403,
	} {
		if got := visit(l, "shop", path, "203.0.113.7:1"); got != want {
			t.Errorf("%s got %d, want %d", path, got, want)
		}
	}
}

func TestPathBlocksForOneApp(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir)
	now := time.Now()
	one := addPath(t, l, "shop", "/.env", now.Add(time.Hour))
	addPath(t, l, "shop", "/.git", time.Time{})
	l = open(t, dir) // they survive a restart
	l.now = func() time.Time { return now }
	check := func(app, path string, want int) {
		t.Helper()
		if got := visit(l, app, path, "203.0.113.7:1"); got != want {
			t.Errorf("%s%s got %d, want %d", app, path, got, want)
		}
	}
	check("shop", "/.env", 403)
	check("shop", "/.git/config", 403)
	check("blog", "/.env", 200)
	for _, b := range l.Blocks() {
		if b.Refused != 1 {
			t.Errorf("%s refused %d requests", b.PathPrefix, b.Refused)
		}
	}
	now = now.Add(time.Hour)
	check("shop", "/.env", 200)
	check("shop", "/.git/config", 403)
	if again := addPath(t, l, "shop", "/.env", time.Time{}); again.ID != one.ID {
		t.Error("the same path got another ID")
	}
	if _, err := l.Remove(one.ID); err != nil {
		t.Fatal(err)
	}
	check("shop", "/.env", 200)
}

func FuzzReadings(f *testing.F) {
	f.Add("/a%2fb/../%2eenv;x")
	f.Fuzz(func(t *testing.T, path string) {
		all, clear := readings(path)
		if clear && len(all) == 0 {
			t.Error("a path without a reading")
		}
	})
}

func BenchmarkReadings(b *testing.B) {
	for name, path := range map[string]string{
		"plain": "/products/12/reviews", "worst": "/" + strings.Repeat("a%252f..;%2f/;b//../", maxPath/20-1),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				readings(path)
			}
		})
	}
}
