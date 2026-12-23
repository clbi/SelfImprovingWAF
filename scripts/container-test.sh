#!/usr/bin/env bash
# Starts the given WAF image in front of a second copy of itself, and checks
# proxying, reload and shutdown.
set -euo pipefail

image=$1
dir=$(mktemp -d)
net=waf-test-$$
front=$net-front
back=$net-back

cleanup() {
  docker logs "$front" 2>&1 || true
  docker rm -f "$front" "$back" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap cleanup EXIT

config() { # file, domain, upstream
  printf 'apps:\n  - {name: test, domains: [%s], upstreams: ["%s"]}\n' "$2" "$3" >"$dir/$1"
  chmod 644 "$dir/$1"
}

expect() { # status, domain
  local got=
  for _ in $(seq 50); do
    got=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: $2" "http://$address/" || true)
    if [ "$got" = "$1" ]; then return; fi
    sleep 0.1
  done
  echo "expected status $1 for $2, got $got" >&2
  exit 1
}

chmod 755 "$dir"
docker network create "$net" >/dev/null
# The back WAF does not know a.test, so it answers 421 without an upstream.
# The front one answers 502 when it cannot reach the back.
config back.yaml unused.test http://127.0.0.1:1
config front.yaml a.test "http://$back"
docker run -d --name "$back" --network "$net" -v "$dir:/etc/waf:ro" "$image" -config /etc/waf/back.yaml >/dev/null
docker run -d --name "$front" --network "$net" -p 127.0.0.1::80 -v "$dir:/etc/waf:ro" "$image" -config /etc/waf/front.yaml >/dev/null
address=$(docker port "$front" 80/tcp | head -1)

expect 421 a.test
docker logs "$front" 2>&1 | grep '"path":"/","status":421' >/dev/null

config front.yaml b.test http://127.0.0.1:1
docker kill --signal HUP "$front" >/dev/null
expect 502 b.test

docker exec "$front" /waf api -config /etc/waf/front.yaml /v1/status | grep '"version":"ci"' >/dev/null

# The image carries the SBOM of the binary in it. Only the time differs.
docker cp -q "$front:/waf.cdx.json" "$dir/image.json"
docker exec "$front" /waf sbom >"$dir/binary.json"
diff <(grep -v '"timestamp"' "$dir/image.json") <(grep -v '"timestamp"' "$dir/binary.json")
grep '"purl": "pkg:github/coreruleset/coreruleset@' "$dir/image.json" >/dev/null

docker stop "$front" >/dev/null
code=$(docker inspect -f '{{.State.ExitCode}}' "$front")
[ "$code" = 0 ] || { echo "exit code $code after stop" >&2; exit 1; }

size=$(docker image inspect -f '{{.Size}}' "$image")
echo "image size: $((size / 1000000)) MB"
