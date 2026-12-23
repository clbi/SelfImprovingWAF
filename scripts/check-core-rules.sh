#!/usr/bin/env bash
# Fails if the copied OWASP Core Rule Set has a newer release in its LTS version.
set -euo pipefail

ruleset=$(dirname "$0")/../internal/crs/ruleset
have=$(sed -n 's/^const Version = "\(.*\)"$/\1/p' "$ruleset/ruleset.go")
newest=$(git ls-remote --refs --tags https://github.com/coreruleset/coreruleset "${have%.*}.*" |
  sed 's|.*refs/tags/||' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1)
if [ "$have" != "$newest" ]; then
  echo "The Core Rule Set is $have, but $newest is out. Run internal/crs/ruleset/update.sh $newest" >&2
  exit 1
fi
echo "The Core Rule Set is $have, the newest."
