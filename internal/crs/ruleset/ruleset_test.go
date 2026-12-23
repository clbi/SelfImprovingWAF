package ruleset

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// The SBOM states Version, so it must match the rules.
func TestVersionMatchesRules(t *testing.T) {
	want := strings.TrimPrefix(Version, "v")
	tag := regexp.MustCompile(`ver:'OWASP_CRS/([^']*)'`)
	files, err := fs.Glob(FS, "rules/*.conf")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, name := range files {
		text, err := fs.ReadFile(FS, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range tag.FindAllSubmatch(text, -1) {
			found++
			if got := string(match[1]); got != want {
				t.Fatalf("a rule in %s has version %s, want %s", name, got, want)
			}
		}
	}
	if found == 0 {
		t.Fatal("no rule states its version")
	}
}
