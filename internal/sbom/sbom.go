// Package sbom lists what a WAF binary is built from, as a CycloneDX software
// bill of materials (SBOM).
package sbom

import (
	"encoding/json"
	"io"
	"net/url"
	"runtime/debug"
	"strings"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/crs/ruleset"
)

type document struct {
	Format       string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	Version      int          `json:"version"`
	Metadata     metadata     `json:"metadata"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies"`
}

type metadata struct {
	Timestamp string    `json:"timestamp"`
	Component component `json:"component"`
}

type component struct {
	Type     string    `json:"type"`
	Ref      string    `json:"bom-ref"`
	Name     string    `json:"name"`
	Version  string    `json:"version"`
	Licenses []license `json:"licenses,omitempty"`
	PURL     string    `json:"purl"`
}

type license struct {
	Expression string `json:"expression"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// Write writes the SBOM of the binary that info was read from. The version is
// the WAF's own. Go records which modules are in a binary but not how they
// depend on each other, so all of them are listed as dependencies of the WAF.
func Write(w io.Writer, info *debug.BuildInfo, version string, now time.Time) error {
	app := goModule(info.Main.Path, version)
	app.Type = "application"

	// Vulnerability databases and scanners call Go's standard library stdlib.
	goVersion, _, _ := strings.Cut(strings.TrimPrefix(info.GoVersion, "go"), " ")
	components := []component{goModule("stdlib", goVersion)}
	for _, module := range info.Deps {
		if module.Replace != nil {
			module = module.Replace
		}
		components = append(components, goModule(module.Path, module.Version))
	}
	// Copied into this repository, so Go does not know about it.
	components = append(components, component{
		Type:     "library",
		Name:     "coreruleset",
		Version:  ruleset.Version,
		Licenses: []license{{Expression: "Apache-2.0"}},
		PURL:     "pkg:github/coreruleset/coreruleset@" + ruleset.Version,
	})

	app.Ref = app.PURL
	parts := dependency{Ref: app.Ref}
	for i := range components {
		components[i].Ref = components[i].PURL
		parts.DependsOn = append(parts.DependsOn, components[i].Ref)
	}

	out := json.NewEncoder(w)
	out.SetIndent("", "  ")
	out.SetEscapeHTML(false)
	return out.Encode(document{
		Format:       "CycloneDX",
		SpecVersion:  "1.6",
		Version:      1,
		Metadata:     metadata{Timestamp: now.UTC().Format(time.RFC3339), Component: app},
		Components:   components,
		Dependencies: []dependency{parts},
	})
}

func goModule(path, version string) component {
	// Package URLs for Go modules are lower case. A + in a version, as in
	// v2.0.0+incompatible, must be escaped.
	purl := "pkg:golang/" + strings.ToLower(path)
	if version != "" {
		purl += "@" + url.QueryEscape(version)
	}
	return component{Type: "library", Name: path, Version: version, PURL: purl}
}
