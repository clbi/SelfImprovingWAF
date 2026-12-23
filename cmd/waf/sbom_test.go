package main

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Builds the real binary, and checks that its SBOM has every module that Go
// says the code comes from, and the parts that Go does not know about.
func TestSBOMIsComplete(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "waf")
	output(t, "go", "build", "-trimpath", "-ldflags", "-s -w -X main.version=1.2.3", "-o", binary, ".")

	var got struct {
		Metadata struct {
			Component struct{ Version, PURL string }
		}
		Components []struct{ PURL string }
	}
	if err := json.Unmarshal([]byte(output(t, binary, "sbom")), &got); err != nil {
		t.Fatal(err)
	}
	if purl := got.Metadata.Component.PURL; purl != "pkg:golang/github.com/clbi/selfimprovingwaf@1.2.3" {
		t.Errorf("the WAF itself is %q", purl)
	}

	goVersion := strings.TrimPrefix(strings.Fields(output(t, "go", "env", "GOVERSION"))[0], "go")
	want := []string{"pkg:golang/stdlib@" + goVersion}
	modules := output(t, "go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}{{end}}{{end}}", ".")
	for _, module := range strings.Fields(modules) {
		want = append(want, "pkg:golang/"+strings.ToLower(module))
	}
	slices.Sort(want)
	want = slices.Compact(want)

	var purls []string
	rules := false
	for _, c := range got.Components {
		if strings.HasPrefix(c.PURL, "pkg:github/coreruleset/coreruleset@v") {
			rules = true
			continue
		}
		purls = append(purls, c.PURL)
	}
	slices.Sort(purls)
	if !slices.Equal(purls, want) {
		t.Errorf("the SBOM has\n%s\nwant\n%s", strings.Join(purls, "\n"), strings.Join(want, "\n"))
	}
	if !rules {
		t.Error("the Core Rule Set is missing")
	}
}

func output(t *testing.T, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v\n%s", cmd, err, &stderr)
	}
	return string(out)
}
