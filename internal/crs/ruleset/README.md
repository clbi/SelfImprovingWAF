# OWASP Core Rule Set

Unmodified copy of `rules/` from https://github.com/coreruleset/coreruleset, tag `v4.25.3` (LTS),
commit `4e35c7cbd92487a2c98d5dda0ed8178965f24775`. Licensed under Apache 2.0, see `LICENSE`.

The rules are copied because the Go module `corazawaf/coraza-coreruleset` stops at 4.25.0, which
lacks the bypass fixes in the later 4.25 LTS releases.

Update with `./update.sh v4.25.4`, then run `go test ./internal/crs/...`. Do not edit the rules
here; use `crs.Config` instead.
