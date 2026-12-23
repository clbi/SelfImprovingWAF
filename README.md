# SelfImprovingWAF

A slim web application firewall and reverse proxy that learns the apps it protects. See [the design](docs/design.md). It is under construction: right now it proxies, but does not block anything yet.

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

To change the configuration through the API, mount the folder without `:ro` and make it writable for user 65532.
