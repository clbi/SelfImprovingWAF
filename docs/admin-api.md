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
| `operate` | Also block addresses and paths, approve, reject and retire rules, start scans and send deploy signals |
| `full` | Also read and replace the configuration, and delete examples. `admin.token` has this access |

The log names the client in every change it makes. `waf api` uses `admin.token`, or else the client with the most access.

### Follow events

`GET /v1/events` lists [events](events.md), such as blocked requests, oldest first. Save `next_cursor` and send it as `cursor` the next time, for example every ten seconds. Unlike in other lists, it is always there.

```json
{"items": [], "next_cursor": "...", "more": false, "missed": false}
```

- If `more` is true, there is more to read at once.
- The latest 10,000 events are kept in memory. `missed` is true if events after your cursor are gone, because there were too many or because the WAF restarted. The WAF's log has all blocked requests.

The WAF can also [send events as syslog](events.md#send-as-syslog).

### Block an address or a path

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

To block everything that starts with a path instead, send this to the same address:

```json
{"path_prefix": "/.env", "app": "shop", "reason": "scanning"}
```

- With `app`, the block applies to that app only. Without it, it applies to all apps, also those added later. Expiry, removal and `refused` work as for addresses.
- `/.env` also blocks `/.env.local`, and `/admin` also blocks `/administration`. End with a slash, as in `/admin/`, to block only what is below. Then `/admin` itself is not blocked.
- Case does not matter. Other ways to write the path are blocked too, such as `/%2eenv`, `//.env` and `/x/../.env`. If a path is so entangled that nobody can tell where it leads, it is refused in apps that have a blocked path. So is a path over 8 kB.
- Write the prefix decoded. It cannot contain `%`, `?`, `#`, `;` or `\`, or have empty segments, `.` or `..`.
- A prefix needs at least 3 characters besides `/`. If the [map](#map) shows that visitors use an address below the prefix, the answer is `409` with the code `path_in_use`. Send `"force": true` to block it anyway. The WAF cannot warn about what it has not learned yet.
- The scanner is not affected, since it does not go through the WAF.

## Common behaviour

- Answers are JSON unless stated otherwise. Times are in RFC 3339 format.
- Errors look like `{"error": {"code": "...", "message": "..."}}`. Use the code in programs, since messages can change.
- Unknown or misspelled query parameters and body fields are errors. They are never ignored.
- An endpoint is written as a method and a path template, such as `GET /orders/{id}`. In a query string, encode it: `endpoint=GET%20/orders/%7Bid%7D`.
- Lists look like `{"items": [...], "next_cursor": "..."}`. `limit` is 1 to 1000, by default 100. To get the next page, send `next_cursor` as `cursor`. On the last page it is missing.

## Endpoints

| Method and path | Query or body | Answer |
| --- | --- | --- |
| `GET /v1/status` | | Version, uptime, the apps with their approval mode, and the [client](#status) that asks |
| `GET /v1/apps/{app}/map` | | The [map](#map) as JSON, or as Markdown with `Accept: text/markdown` |
| `GET /v1/apps/{app}/map/changes` | `since`, a time | List of [changes to the map](#map-change), oldest first |
| `GET /v1/apps/{app}/examples` | `endpoint` | List of examples, newest first. Masked fields have `"masked": true` and no value. Names that few visitors have used are shown as `{unconfirmed}` |
| `DELETE /v1/apps/{app}/examples` | `endpoint` | `{"deleted": 12}`. **Without `endpoint`, all of the app's examples are deleted** |
| `GET /v1/apps/{app}/rules` | `state`: `proposed`, `active`, `paused`, `rejected` or `retired`. `pending`: `true` for rules with a pending change, `false` for the others | List of [rules](#rule), ordered by ID |
| `GET /v1/apps/{app}/rules/{id}` | | One [rule](#rule) |
| `POST /v1/apps/{app}/rules/{id}/replay` | | Replay report. Changes nothing |
| `POST /v1/apps/{app}/rules/{id}/approve` | `{"version": 3}`, optionally `actor` | The rule after the change |
| `POST /v1/apps/{app}/rules/{id}/reject` | `{"version": 3}`, optionally `actor` | The rule after the change |
| `POST /v1/apps/{app}/rules/{id}/retire` | `{"version": 3}`, optionally `actor` | The rule after the change |
| `POST /v1/apps/{app}/rules/approve` | `{"rules": [{"id": "RULE_ID", "version": 3}]}`, at most 1000, optionally `actor` | `{"items": [...]}`, with a `rule` or an `error` for each `id` |
| `POST /v1/apps/{app}/rules/reject` | The same | The same |
| `GET /v1/apps/{app}/findings` | | List of findings, newest first |
| `POST /v1/apps/{app}/scan` | | `202` when the scan has started |
| `POST /v1/apps/{app}/deployed` | Optional `{"endpoints": ["GET /orders/{id}"]}` | `202` when the signal is received |
| `GET /v1/events` | `app` | List of [events](#follow-events), oldest first |
| `GET /v1/blocks` | | List of [blocks](#block-an-address-or-a-path), newest first |
| `POST /v1/blocks` | `{"address": "203.0.113.7"}` or `{"path_prefix": "/.env"}`, optionally `expires_at` and `reason`. With `path_prefix` also `app` and `force` | The block |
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

If several people decide through the same client, it can send `actor` with who it was, such as `{"version": 3, "actor": "Kim"}`. It is at most 200 bytes. The WAF saves it in the rule's history, the log and the [event](events.md), next to the name of the client. The client's name is verified by its token. `actor` is only what the client says, so do not use it as proof of who decided.

### Deploy signal

Send it after a deploy, so that the WAF does not have to discover the update by itself. The app is scanned in both cases. With a list of endpoints, the learned rules for them pause at once. Without one, the result of the scan decides what pauses.

If the app is not scanned, the list is needed, and a signal without it is answered with `not_scanned`.

### Changing the configuration

The file is returned as it is, comments included. `PUT` takes YAML with `Content-Type: application/yaml`, or JSON with `application/json`.

```sh
curl -D headers.txt -o waf.yaml http://localhost:9180/v1/config
# edit waf.yaml, and use the ETag from headers.txt
curl -X PUT -H 'Content-Type: application/yaml' -H 'If-Match: "ETAG"' \
  --data-binary @waf.yaml http://localhost:9180/v1/config
```

The new configuration is checked, written to the file and then taken into use without downtime. If any step fails, the previous one stays in use and in the file. Secrets are references to files or environment variables, so they are never part of the answer.

## Data formats

Fields marked *optional* are left out when they do not apply. New fields and new values can be added, so a program should accept what it does not know.

Paths and field names come from visitors, and explanations contain them. A web page must escape them.

### Status

```json
{
  "version": "...",
  "started_at": "2026-01-31T12:00:00Z",
  "uptime_seconds": 3600,
  "client": {"name": "soc", "access": "operate"},
  "apps": [{"name": "shop", "domains": ["shop.example.com"], "approval_mode": "approve"}]
}
```

`approval_mode` is `approve` or `auto`. `client` is the owner of the token that was sent, and `access` is `read`, `operate` or `full`. The name is `owner` for `admin.token`, and `local` when no token is needed. Use it to show from the start what a user interface may do.

### Map

```json
{
  "app": "shop",
  "updated_at": "2026-01-31T12:00:00Z",
  "endpoints": [
    {
      "method": "POST",
      "path": "/orders/{id}",
      "requests": 1200,
      "sources": 85,
      "first_seen": "2026-01-02T08:00:00Z",
      "last_seen": "2026-01-31T11:58:00Z",
      "statuses": [200, 400],
      "fields": [
        {"in": "path", "name": "2", "type": "integer", "required": true, "sensitive": false, "sources": 85},
        {"in": "json", "name": "items[].quantity", "type": "integer", "required": true, "sensitive": false, "min": 1, "max": 40, "sources": 85}
      ]
    }
  ]
}
```

| Endpoint | Meaning |
| --- | --- |
| `method`, `path` | `path` is a template. Its placeholders are `{id}`, `{uuid}`, `{date}`, `{email}`, `{token}`, `{text}`, `{name}` and `{file}` |
| `requests`, `sources` | Requests that the app accepted, and how many independent visitors they came from. Both are 0 for an address that only the scanner has found |
| `first_seen`, `last_seen` | Optional |
| `statuses` | Optional. The status codes that the app has answered with |
| `fields` | The inputs that enough visitors have used |

| Field | Meaning |
| --- | --- |
| `in` | `path`, `query`, `form`, `json` or `cookie` |
| `name` | In a path, the number of the segment, counted from 1. In JSON, the place, such as `items[].quantity`, or `$` for a body that is a single value |
| `type` | One or more of `empty`, `null`, `bool`, `integer`, `decimal`, `uuid`, `date`, `datetime`, `email`, `url`, `token`, `word`, `text` and `file`, separated by a comma and a space. A `word` has only letters, digits, dashes and underscores |
| `required` | Whether every accepted request has had it |
| `sensitive` | Whether its values are masked in the examples |
| `min`, `max` | Optional. The lowest and highest number seen |
| `max_length` | Optional. The longest value seen |
| `sources` | How many independent visitors have used it |

### Map change

```json
{"id": "c_0f3a5b1c2d4e6f70", "time": "2026-01-31T12:00:00Z", "endpoint": "POST /orders/{id}", "kind": "field confirmed", "description": "field confirmed: note in json"}
```

| `kind` | Meaning |
| --- | --- |
| `endpoint confirmed` | Enough visitors have used an address for it to be on the map |
| `field confirmed` | The same for a field, which `description` names |
| `found by scanner` | The scanner found the address |
| `relearning` | The app was updated, and the address is being learned again |

### Rule

```json
{
  "id": "r_5d41402abc4b2a76",
  "version": 4,
  "kind": "limits",
  "state": "active",
  "endpoint": "POST /orders/{id}",
  "field": {"in": "body", "name": "items[].quantity"},
  "condition": "{\"min\":0,\"max\":60}",
  "explanation": "...",
  "evidence": {"requests": 1200, "sources": 85, "first_seen": "2026-01-02T08:00:00Z", "last_seen": "2026-01-31T11:58:00Z"},
  "pending": {"loosens": true, "condition": "{\"min\":0,\"max\":150}", "explanation": "..."},
  "history": [
    {"time": "2026-01-09T08:00:00Z", "version": 1, "state": "proposed", "by": "waf", "reason": "..."},
    {"time": "2026-01-10T09:30:00Z", "version": 2, "state": "approved", "by": "person", "client": "soc", "actor": "Kim", "reason": "..."}
  ]
}
```

| Rule | Meaning |
| --- | --- |
| `kind` | See the next table |
| `state` | `proposed`, `active`, `paused`, `rejected` or `retired`. Only `active` rules block |
| `endpoint` | Optional. Without a method when the rule covers all methods. Missing when the rule covers the whole app |
| `field` | Optional, for rules on a single field. `in` is `path`, `query`, `body` or `cookie`, where `body` means both forms and JSON |
| `condition` | What a request must fulfil, as JSON in a string. Show `explanation` to people instead |
| `evidence` | What the rule is based on. `finding` is optional, and is the ID of the finding behind an access rule |
| `trial` | Optional: `since`, `requests`, `would_block` and `undetermined`. See [Deciding on a rule](#deciding-on-a-rule) |
| `pending` | Optional. `remove` is true if the map no longer supports the rule, and then there is no `condition` |
| `history` | Oldest first, at most 100 steps |

| `kind` | Stops | Keys in `condition` |
| --- | --- | --- |
| `method` | Methods that the path does not use | `methods` |
| `unknown_field` | Fields that are not on the map | `fields`, each with `in` and `name` |
| `type` | A field with the wrong type of value | `types`: `integer`, `number`, `boolean`, or a type from the map |
| `limits` | A number out of range, or a text that is too long | `min`, `max`, `max_length` |
| `unknown_path` | Paths that are not on the map | `paths` |
| `access` | Visitors from outside the given networks | `networks` |

Every kind can also have `except`: paths that match the rule's own path but have rules of their own.

In `history`, `state` is what happened:

- By `waf`: `proposed`, `proposal changed`, `proposed again`, `withdrawn`, `activated`, `reactivated`, `paused`, `still paused`, `trial restarted`, `change proposed`, `change withdrawn`, `change activated`, `removal activated`.
- By `person`: `approved`, `rejected`, `retired`, `change approved`, `change rejected`, `removal approved`. These have `client`, and `actor` if the client sent it. Decisions from before the WAF saved this have neither.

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
| 409 | `path_in_use` | Visitors use an address that the block would stop. See [Block an address or a path](#block-an-address-or-a-path) |
| 409 | `too_many_blocks` | 10,000 blocks are already in force |
| 409 | `scan_running` | The app is already being scanned |
| 409 | `not_scanned` | The WAF does not scan this app, because `scan.enabled` is false, it only has static files, or its upstream has a path |
| 409 | `config_read_only` | The configuration file or its folder cannot be written, for example because it is mounted read-only |
| 409 | `invalid_config` | On `GET`: the file on disk has been edited and is not valid. The answer still has its `ETag`, so it can be replaced |
| 412 | `config_changed` | The file has changed since the `ETag` in `If-Match` |
| 413 | `body_too_large` | The limit is 1 MiB by default |
| 415 | `unsupported_media_type` | The `Content-Type` is missing or wrong |
| 422 | `invalid_config` | On `PUT`: the new configuration is not valid. The message says why |
| 428 | `if_match_required` | `PUT /v1/config` needs `If-Match` |
| 500 | `reload_failed` | The new configuration is valid but could not be started, for example because a port is taken |
| 500 | `internal` | See the WAF's log |
