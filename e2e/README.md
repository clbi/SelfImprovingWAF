# Test against a real app

Runs the WAF's container in front of [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), a web shop that is insecure on purpose, and follows it from the first visitor, through learning and approved rules, until the app has been updated and learned again. Needs Linux and Docker. Nothing outside this machine is contacted, except to download the images.

```sh
docker build -t waf .
go test -tags e2e -count=1 ./e2e
```

Set `WAF_IMAGE` to test an image with another name.

- **Visitors** come from different loopback addresses, `127.0.1.1` and up, because the WAF only trusts what several independent sources do. That is why the WAF's container shares the network of the machine.
- **Times** such as how often the scanner looks for an update are much shorter than the defaults. See `startWAF` in `harness_test.go`.
- **HTTPS** uses [Pebble](https://github.com/letsencrypt/pebble), a small certificate authority that runs on this machine. It is built from source on every run.

| Test | What it covers |
| --- | --- |
| `TestWAF` | Known attacks, scanning, proposals, approval, restart, stored secrets, update and relearning |
| `TestAutoApproval` | Rules that activate themselves |
| `TestHTTPS` | Certificate, redirect from HTTP, and restart |
| `TestBehindProxy` | Trusted proxies, and visitors who fake their address |

## Test another app

Describe the app in a file next to `juiceshop_test.go`, and point `target` in `target_test.go` to it. The app must be a container image, and a second version of it is needed to test updates.
