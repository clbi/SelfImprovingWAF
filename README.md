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

### Without a container

The WAF is one static binary, which also runs directly under systemd, for example in a small LXC. It does not need root.

```sh
CGO_ENABLED=0 go build -trimpath -o waf ./cmd/waf
sudo install waf /usr/local/bin/
sudo useradd --system --no-create-home --shell /usr/sbin/nologin waf
sudo mkdir -p /etc/waf && sudo cp waf.yaml /etc/waf/
sudo cp contrib/waf.service /etc/systemd/system/
sudo systemctl enable --now waf
```

Set `data_dir: /var/lib/waf` in `waf.yaml`. Read the log with `journalctl -u waf`, and reload the configuration with `systemctl reload waf`. In an unprivileged LXC, turn on the `nesting` feature, which systemd needs to isolate the service.

### In place of Caddy

[Replace Caddy](docs/replace-caddy.md) describes how to run the WAF next to Caddy with the same configuration and certificates, compare them with `waf compare`, and move the traffic in a way that can be undone.

### Behind another proxy

If a load balancer, CDN or other proxy sends traffic to the WAF, list its addresses:

```yaml
trusted_proxies: [172.18.0.0/16]
```

The visitor's address is then taken from `X-Forwarded-For`. Without the setting, every visitor looks like the proxy: nothing is learned with the default settings, and access rules see the proxy's address, which is often on an internal network that they let through.

- List only proxies you control, and as narrowly as you can. Anyone who can connect from a listed network can fake an address.
- The proxy must add the address it was called from to `X-Forwarded-For`, or replace the header. If it passes the header on unchanged, visitors can fake their address.
- The app gets the same address in `X-Forwarded-For`. Other headers that hold the visitor's address, such as `X-Real-IP` and `CF-Connecting-IP`, are overwritten with it when they are sent.
- If the proxy handles HTTPS, set `https: false` on the app, so that the WAF does not try to get certificates of its own.

### Look inside

See what the WAF is doing through its [admin API](docs/admin-api.md), which is only reachable from inside the container by default:

```sh
docker exec waf /waf api /v1/status
```

To let another system follow events and control the WAF over the network, see [Connect another system](docs/admin-api.md#connect-another-system). [Events](docs/events.md) can also be sent as syslog.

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

CI checks the Go version and the modules against known vulnerabilities for every change and once a day. The daily run also fails when the Core Rule Set has a newer release.

To change the configuration through the API, mount the folder without `:ro` and make it writable for user 65532.
