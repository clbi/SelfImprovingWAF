// Package ruleset embeds the OWASP Core Rule Set.
package ruleset

import "embed"

// Version is the release that the rules come from. update.sh sets it.
const Version = "v4.25.3"

// FS holds the rule files under rules/.
//
//go:embed rules/*.conf rules/*.data
var FS embed.FS
