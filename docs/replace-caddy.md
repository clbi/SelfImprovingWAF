# Replace Caddy

Run the WAF next to Caddy with the same configuration, compare the two, and then move the traffic. Caddy is not changed, so moving back is only a matter of pointing the traffic at it again.

## 1. Translate the configuration

| Caddyfile | `waf.yaml` |
| --- | --- |
| Site address, `shop.example.com` | An entry under `apps` with `domains` |
| `*.example.com` with a `host` matcher for each name | One app for each name, so that each gets its own map |
| `http://` in front of a site address | `https: false` |
| `reverse_proxy app:3000` | `upstreams: ["http://app:3000"]` |
| `lb_policy`, `health_uri` | `load_balancing` |
| `root` and `file_server` | `static: {root: /srv/docs}` |
| `try_files {path} /index.html` | `static: {fallback: index.html}` |
| `encode gzip` | `compress: true` |
| `redir /old /new permanent` | `redirects: [{from: /old, to: /new, status: 301}]` |
| `header X-Frame-Options DENY` | `headers: {response: {set: {X-Frame-Options: DENY}}}` |
| `tls_trust_pool file`, `tls_server_name` | `upstream_tls: {ca_file: ..., server_name: ...}` |
| `remote_ip` matcher that lets some networks in | `connect_from`. Others get 403 |
| `header_up` in `reverse_proxy` | `headers: {request: ...}` |
| `trusted_proxies`, `client_ip_headers` | `trusted_proxies`, for all apps. The visitor is read from `X-Forwarded-For`, which Cloudflare also sends |
| `header_up X-Forwarded-For {client_ip}` | Always done |
| `email`, `acme_ca` | `tls: {email: ..., directory_url: ...}` |
| `import` of a snippet | Repeat the settings, or use a YAML anchor |

These have no counterpart yet: `basic_auth`, `forward_auth`, HTTP/3, sending paths of one domain to different upstreams (`handle`, `handle_path`, `route`), a fixed answer (`respond`), upstreams whose certificate is not checked at all (`tls_insecure_skip_verify`), wildcard certificates through DNS, `tls internal`, sending another `Host` to the upstream (`header_up Host`), and compression other than gzip. Leave a site that depends on one of them on Caddy.

The WAF is also stricter than Caddy. Look for these per app:

- **Uploads:** request bodies over 12.5 MB are refused. Raise `protection.request_body_limit`, in bytes, for apps that receive files.
- **Methods and formats:** WebDAV and similar need `protection.allowed_methods`, and unusual request bodies need `protection.extra_content_types`.
- **Known attacks** are blocked from the start. To only log them while you compare, set `protection: {mode: detect}`.
- **The scanner** starts looking through each app at once. It only reads, and `scan: {enabled: false}` turns it off.

Some apps only believe visitor addresses from proxies they know, and answer others with an error. Add the WAF's address to that list in the app, and keep Caddy's.

## 2. Bring Caddy's certificates

The WAF cannot get certificates for domains that still point at Caddy. Give it a copy of those that Caddy has. They are in `certificates/` in Caddy's data folder, which is `/var/lib/caddy/.local/share/caddy` for the Debian package and `/data/caddy` in the container. Only copy the folder of the authority in use, such as `acme-v02.api.letsencrypt.org-directory`.

```yaml
tls:
  certificate_dir: /etc/waf/certs
```

The folder has private keys: only the WAF's user should be able to read it.

- A copied certificate is used until a third of its lifetime remains. By then the domain points at the WAF, which gets the next one itself. If it does not, the WAF keeps trying once an hour and serves the copy meanwhile.
- A **wildcard** certificate is only ever read from the folder. Copy it again when it is renewed. The WAF looks at the folder every hour, and logs a warning when a certificate is due.

## 3. Install in an LXC

A small unprivileged Debian container is enough: one core, 512 MB of memory and 4 GB of disk. Turn on `nesting`, which systemd needs to isolate the service, and give it a fixed address. Then follow [Without a container](../README.md#without-a-container) and check the configuration before starting:

```sh
waf -check -config /etc/waf/waf.yaml
```

The new address needs the same access to the apps as Caddy has, if there is a firewall between them.

## 4. Compare

Ask both proxies for every domain, without pointing anything at the WAF:

```sh
waf compare -old 192.0.2.10 -new 192.0.2.20 -path /login
```

It connects to each address directly, checks the certificate, and lists differences in status, redirects, content type and which headers are sent. Add `-host` for names that only a wildcard covers. To try a domain in a browser, point it at the WAF in the `hosts` file of your own computer.

## 5. Move the traffic

Point ports 80 and 443 at the WAF, in the router's port forwarding or in DNS. Lower the DNS records' TTL beforehand. Follow the log with `journalctl -fu waf`.

**To move back**, point the traffic at Caddy again. Leave it running until you are sure. Caddy cannot renew its certificates while the domains point at the WAF, so its copies expire after a while: move back before that, or give it a moment to get new ones.
