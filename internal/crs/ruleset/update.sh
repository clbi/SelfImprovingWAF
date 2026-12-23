#!/bin/sh
# Replaces the vendored OWASP Core Rule Set with the given release tag.
set -eu
tag=${1:?usage: update.sh <tag, e.g. v4.25.4>}
dir=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git clone --quiet --depth 1 --branch "$tag" https://github.com/coreruleset/coreruleset "$tmp/crs"
commit=$(git -C "$tmp/crs" rev-parse HEAD)
rm -f "$dir"/rules/*
cp "$tmp"/crs/rules/*.conf "$tmp"/crs/rules/*.data "$dir/rules/"
cp "$tmp/crs/LICENSE" "$dir/LICENSE"
sed -i.bak -e "s/tag \`v[0-9.]*\`/tag \`$tag\`/" -e "s/commit \`[0-9a-f]*\`/commit \`$commit\`/" "$dir/README.md"
rm "$dir/README.md.bak"
sed -i.bak -e "s/^const Version = .*/const Version = \"$tag\"/" "$dir/ruleset.go"
rm "$dir/ruleset.go.bak"
echo "Core Rule Set $tag ($commit)"
