# SelfImprovingWAF

A slim web application firewall and reverse proxy that learns the apps it protects. See [the design](docs/design.md). It blocks known attacks from the start. While traffic flows it builds a map of each app and proposes rules from it, which you approve through the [admin API](docs/admin-api.md).

## Run

Copy `waf.example.yaml` to `waf.yaml`, point it at your app, and start the container:

```sh
docker build -t waf .
docker run --name waf -p 80:80 -p 443:443 -v "$PWD:/etc/waf:ro" -v waf-data:/data waf
```

Mount the folder, not the single file. Many editors replace a file when they save, and the container would keep seeing the old one.

Reload the configuration without downtime:

```sh
docker kill --signal HUP waf
```

If the new configuration is invalid, the WAF logs the error and keeps the previous one.

See what the WAF is doing through its [admin API](docs/admin-api.md), which is only reachable from inside the container by default:

```sh
docker exec waf /waf api /v1/status
```

Read the map of an app, and see which rules it has led to:

```sh
docker exec waf /waf api -H 'Accept: text/markdown' /v1/apps/shop/map
docker exec waf /waf api '/v1/apps/shop/rules?state=proposed'
```

Every build carries a software bill of materials (SBOM) in CycloneDX format. It lists the Go version, every Go module and the OWASP Core Rule Set. The binary writes its own, and the image also has it as `/waf.cdx.json`, where scanners can find it:

```sh
docker exec waf /waf sbom
```

The image's root certificates, copied from Alpine, are not in the list.

To change the configuration through the API, mount the folder without `:ro` and make it writable for user 65532.
