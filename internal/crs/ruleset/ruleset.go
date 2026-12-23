// Package ruleset embeds the OWASP Core Rule Set.
package ruleset

import "embed"

// FS holds the rule files under rules/.
//
//go:embed rules/*.conf rules/*.data
var FS embed.FS
