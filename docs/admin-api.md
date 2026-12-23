# Admin API

Lets a person and other programs read the map, decide on rules and change settings while the WAF runs. Terms are defined in [CONTEXT.md](../CONTEXT.md).

The package `internal/adminapi` implements everything below.

## Access

- The API has its own address, `127.0.0.1:9180` by default, and is never reachable through an app's domain. In a container, loopback means inside the container.
- Any other address requires a bearer token of at least 32 characters, and the WAF does not start without one. If a token is configured, it is required on loopback too. Send it as `Authorization: Bearer TOKEN`.
- Other systems get [a token each](#connect-another-system), with only the access they need.
- The API speaks plain HTTP unless `admin.tls` names a certificate. Use it whenever the API is reachable over a network, or the tokens can be read on the way.
- The `Host` header must be `localhost`, a loopback address, the configured address or one of the allowed hosts. Requests from web pages on other sites are refused.
- Every change must have `Content-Type: application/json`, even without a body.
- Every attempted change is logged with time, action, target, result and who made it.

```sh
curl http://localhost:9180/v1/status

curl -X POST -H 'Content-Type: application/json' -d '{"version": 3}' \
  http://localhost:9180/v1/apps/shop/rules/RULE_ID/approve
```

The container has no `curl`, but the WAF can call its own API. It finds the address and the token in the configuration:

```sh
docker exec waf /waf api /v1/status
docker exec waf /waf api -X POST -d '{"version": 3}' /v1/apps/shop/rules/RULE_ID/approve
```

`-d @-` reads the body from standard input, `-H` adds a header and `-i` shows the answer's headers.

## Connect another system

A system that monitors or controls the WAF, such as a security operations center, needs an address it can reach, a token of its own and a certificate to trust.

1. Create a token and a certificate in the configuration folder. The WAF runs as user 65532, which must be able to read them.

   ```sh
   openssl rand -hex 32 > soc-token
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
     -subj /CN=waf.internal -addext subjectAltName=DNS:waf.internal \
     -keyout admin-key.pem -out admin-cert.pem
   sudo chown 65532 soc-token admin-key.pem
   ```

2. Add this to `waf.yaml`:

   ```yaml
   admin:
     listen: ":9180"
     allowed_hosts: [waf.internal]
     tls: {cert: /etc/waf/admin-cert.pem, key: /etc/waf/admin-key.pem}
     clients:
       - name: soc
         token: {file: /etc/waf/soc-token}
         access: operate
   ```

3. Restart the WAF with the port published, on an address that only the other system can reach: `-p 10.0.0.5:9180:9180`. Going from plain HTTP to HTTPS, or from loopback to all addresses, needs a restart. A renewed certificate and changed clients only need a reload.

4. Give the other system the token and `admin-cert.pem`, and try it from there:

   ```sh
   curl --cacert admin-cert.pem -H "Authorization: Bearer $(cat soc-token)" https://waf.internal:9180/v1/status
   ```

| Access | Allows |
| --- | --- |
| `read` (default) | Everything that changes nothing, except reading the configuration. This includes examples, which hold real values from traffic |
| `operate` | Also block addresses, approve, reject and retire rules, start scans and send deploy signals |
| `full` | Also read and replace the configuration, and delete examples. `admin.token` has this access |

The log names the client in every change it makes. `waf api` uses `admin.token`, or else the client with the most access.

### Follow events

`GET /v1/events` lists requests that the WAF blocked or found suspicious, oldest first. Save `next_cursor` and send it as `cursor` the next time, for example every ten seconds. Unlike in other lists, it is always there. If `more` is true, there is more to read at once.

```json
{
  "items": [
    {
      "id": "kXbYtDqWnRzLmPaE",
      "time": "2026-01-31T12:00:00Z",
      "app": "shop",
      "kind": "blocked",
      "source": "core_rules",
      "client": "203.0.113.7",
      "method": "GET",
      "path": "/search",
      "rules": ["942100"],
      "fields": ["ARGS:q"],
      "score": 5
    }
  ],
  "next_cursor": "...",
  "more": false,
  "missed": false
}
```

- `kind` is `blocked`, or `suspected` when the request matched core rules but was let through. `would_block` is true if only the app's `detect` mode saved it.
- `source` is `core_rules`, `learned_rule` or `access_rule`. For the last two, `rules` has the ID of the rule in this API.
- `id` is the reference that the visitor saw on the block page.
- The latest 10,000 events are kept in memory. `missed` is true if events after your cursor are gone, because there were too many or because the WAF restarted. The WAF's log has all blocked requests.
- Visitors choose the method, path and field names. Treat them as untrusted text, which can also hold private data.

### Block an address

```sh
curl --cacert admin-cert.pem -H "Authorization: Bearer $(cat soc-token)" -H 'Content-Type: application/json' \
  -d '{"address": "203.0.113.7", "expires_at": "2026-02-01T12:00:00Z", "reason": "scanning"}' \
  https://waf.internal:9180/v1/blocks
```

- `address` is an IP address or a network such as `203.0.113.0/24`. The widest networks allowed are `/8` for IPv4 and `/16` for IPv6. One IPv6 visitor often has a whole `/64`.
- Without `expires_at`, the block lasts until it is removed.
- The block applies to all apps at once, and survives reloads and restarts. Connections that are already open, such as WebSockets, are not cut.
- Blocking the same address again replaces the reason and the end, and answers `200` instead of `201`.
- Behind another proxy, set `trusted_proxies` in the configuration first. The WAF then blocks the visitor, not the proxy. A trusted proxy cannot be blocked.
- `refused` counts the requests that each block has stopped since the WAF started. They are not events, so that a flood from a blocked address does not push out other events.

## Common behaviour

- Answers are JSON unless stated otherwise. Times are in RFC 3339 format.
- Errors look like `{"error": {"code": "...", "message": "..."}}`. Use the code in programs, since messages can change.
- Unknown or misspelled query parameters and body fields are errors. They are never ignored.
- An endpoint is written as a method and a path template, such as `GET /orders/{id}`. In a query string, encode it: `endpoint=GET%20/orders/%7Bid%7D`.
- Lists look like `{"items": [...], "next_cursor": "..."}`. `limit` is 1 to 1000, by default 100. To get the next page, send `next_cursor` as `cursor`. On the last page it is missing.

## Endpoints

| Method and path | Query or body | Answer |
| --- | --- | --- |
| `GET /v1/status` | | Version, uptime, and the apps with their approval mode |
| `GET /v1/apps/{app}/map` | | The map as JSON, or as Markdown with `Accept: text/markdown` |
| `GET /v1/apps/{app}/map/changes` | `since`, a time | List of changes to the map, oldest first |
| `GET /v1/apps/{app}/examples` | `endpoint` | List of examples, newest first. Masked fields have `"masked": true` and no value. Names that few visitors have used are shown as `{unconfirmed}` |
| `DELETE /v1/apps/{app}/examples` | `endpoint` | `{"deleted": 12}`. **Without `endpoint`, all of the app's examples are deleted** |
| `GET /v1/apps/{app}/rules` | `state`: `proposed`, `active`, `paused`, `rejected` or `retired` | List of rules with explanation, evidence and history |
| `POST /v1/apps/{app}/rules/{id}/replay` | | Replay report. Changes nothing |
| `POST /v1/apps/{app}/rules/{id}/approve` | `{"version": 3}` | The rule after the change |
| `POST /v1/apps/{app}/rules/{id}/reject` | `{"version": 3}` | The rule after the change |
| `POST /v1/apps/{app}/rules/{id}/retire` | `{"version": 3}` | The rule after the change |
| `POST /v1/apps/{app}/rules/approve` | `{"rules": [{"id": "RULE_ID", "version": 3}]}`, at most 1000 | `{"items": [...]}`, with a `rule` or an `error` for each `id` |
| `POST /v1/apps/{app}/rules/reject` | The same | The same |
| `GET /v1/apps/{app}/findings` | | List of findings, newest first |
| `POST /v1/apps/{app}/scan` | | `202` when the scan has started |
| `POST /v1/apps/{app}/deployed` | Optional `{"endpoints": ["GET /orders/{id}"]}` | `202` when the signal is received |
| `GET /v1/events` | `app` | [Blocked and suspicious requests](#follow-events), oldest first |
| `GET /v1/blocks` | | List of [blocked addresses](#block-an-address), newest first |
| `POST /v1/blocks` | `{"address": "203.0.113.7"}`, optionally `expires_at` and `reason` | The block |
| `DELETE /v1/blocks/{id}` | | The block that was removed |
| `GET /v1/notifications` | | List of things to look at in all apps, newest first |
| `GET /v1/config` | | The configuration file as YAML, with an `ETag` |
| `PUT /v1/config` | The complete new configuration, with `If-Match` | `200` when the new configuration is in use |

### Deciding on a rule

`version` is the version of the rule you looked at. If the rule has changed since, the answer is `409` with the code `rule_changed`, and nothing happens. Read the rule again before deciding.

A rule in force can have a `pending` change, because the app is used in a new way. Then `approve` and `reject` are about that change, and `loosens` says whether it lets more requests through. `trial` counts what a rule would have blocked while it was not enforced. Requests under `undetermined` could not be read in full, and are blocked too once the rule is in force.

To decide on several rules at once, send their IDs and versions together. Each rule succeeds or fails on its own, so check the `error` of each item even when the answer is `200`. For example, to approve every proposed rule on methods after reading them:

```sh
curl -s 'http://localhost:9180/v1/apps/shop/rules?state=proposed&limit=1000' > proposed.json
jq -r '.items[] | select(.kind == "method") | .explanation' proposed.json
jq '{rules: [.items[] | select(.kind == "method") | {id, version}]}' proposed.json |
  curl -s -H 'Content-Type: application/json' -d @- http://localhost:9180/v1/apps/shop/rules/approve
```

### Deploy signal

Send it after a deploy, so that the WAF does not have to discover the update by itself. The app is scanned in both cases. With a list of endpoints, the learned rules for them pause at once. Without one, the result of the scan decides what pauses.

### Changing the configuration

The file is returned as it is, comments included. `PUT` takes YAML with `Content-Type: application/yaml`, or JSON with `application/json`.

```sh
curl -D headers.txt -o waf.yaml http://localhost:9180/v1/config
# edit waf.yaml, and use the ETag from headers.txt
curl -X PUT -H 'Content-Type: application/yaml' -H 'If-Match: "ETAG"' \
  --data-binary @waf.yaml http://localhost:9180/v1/config
```

The new configuration is checked, written to the file and then taken into use without downtime. If any step fails, the previous one stays in use and in the file. Secrets are references to files or environment variables, so they are never part of the answer.

## Error codes

| Status | Code | Meaning |
| --- | --- | --- |
| 400 | `invalid_query`, `invalid_body`, `invalid_endpoint` | The request is malformed. The message says how |
| 401 | `unauthorized` | The token is missing or wrong |
| 403 | `host_not_allowed`, `foreign_origin` | See [Access](#access) |
| 403 | `token_required` | The connection did not arrive on loopback, and no token is configured |
| 403 | `insufficient_access` | The token is valid, but its access level does not allow this |
| 404 | `unknown_app`, `not_found` | No such app, rule or address |
| 405 | `method_not_allowed` | See the `Allow` header |
| 409 | `rule_changed` | The rule is no longer at the given version |
| 409 | `invalid_state` | The rule's state does not allow the action |
| 409 | `trusted_proxy` | The address is, or includes, one of the `trusted_proxies` |
| 409 | `too_many_blocks` | 10,000 addresses are already blocked |
| 409 | `scan_running` | The app is already being scanned |
| 409 | `config_read_only` | The configuration file or its folder cannot be written, for example because it is mounted read-only |
| 409 | `invalid_config` | On `GET`: the file on disk has been edited and is not valid. The answer still has its `ETag`, so it can be replaced |
| 412 | `config_changed` | The file has changed since the `ETag` in `If-Match` |
| 413 | `body_too_large` | The limit is 1 MiB by default |
| 415 | `unsupported_media_type` | The `Content-Type` is missing or wrong |
| 422 | `invalid_config` | On `PUT`: the new configuration is not valid. The message says why |
| 428 | `if_match_required` | `PUT /v1/config` needs `If-Match` |
| 500 | `reload_failed` | The new configuration is valid but could not be started, for example because a port is taken |
| 500 | `internal` | See the WAF's log |
