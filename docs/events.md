# Events

Events tell another system, such as a security operations center, what happens in the WAF. The same events can be [sent as syslog](#send-as-syslog) and [fetched from the admin API](admin-api.md#follow-events).

## Format

An event is a flat JSON object. Fields that do not apply are left out.

```json
{
  "id": "kXbYtDqWnRzLmPaE",
  "time": "2026-01-31T12:00:00Z",
  "event": "request_blocked",
  "severity": "warning",
  "app": "shop",
  "source": "core_rules",
  "client_ip": "203.0.113.7",
  "method": "GET",
  "vhost": "shop.example.com",
  "uri": "/search",
  "status": 403,
  "user_agent": "curl/8.5.0",
  "rule_id": "942100",
  "fields": "ARGS:q",
  "score": 5
}
```

| `event` | `severity` | Meaning |
| --- | --- | --- |
| `request_blocked` | `warning` | A request was stopped. `id` is the reference that the visitor saw |
| `request_suspected` | `notice` | A request matched core rules but was let through. `would_block` is true if only the app's `detect` mode saved it |
| `block_added`, `block_removed` | `notice` | `target` is the address, the network or the start of the path. `app` is set if the block is for one app, and `message` the reason that was given |
| `rule_changed` | `notice` | `action` says what happened to the rule in `rule_id`, such as `proposed`, `approved`, `rejected`, `paused` or `retired`. `by` is `person` or `waf`. For a person, `client` is the client of the admin API, and `actor` is who decided according to that client. The WAF has not verified `actor` |
| `scan_started`, `scan_finished` | `info` | A `message` on `scan_finished` means that the scan was interrupted |
| `config_changed` | `notice` | A new configuration is in use. `by` is the client of the admin API, or `file` after a reload |
| `login_failed` | `warning` | A request to the admin API had a missing or wrong token. At most one event a minute for each address |
| `waf_started`, `waf_stopped` | `notice` | |

- `source` is `core_rules`, `learned_rule` or `access_rule`. For the last two, `rule_id` is the rule's ID in the admin API.
- `rule_id` and `fields` separate several values with commas. Texts are cut at 512 bytes, so an event is always smaller than 64 KiB.
- `uri` is the path only. Parts that look like a secret or tell who someone is are replaced, as in `/reset/{masked}` and `/users/{email}`. The same is done in the log. Query strings, bodies, cookies and tokens are never in an event. `fields` names the inputs that matched, without their values.
- Visitors choose the method, host, path, user agent and field names. Treat them as untrusted text, which can also hold private data.
- Requests that are stopped by a [block](admin-api.md#block-an-address-or-a-path) are counted on the block instead of becoming events.

## Send as syslog

```yaml
syslog:
  address: "soc.internal:6514"
  ca: /etc/waf/ca.pem # leave out for a certificate from a public authority
  cert: /etc/waf/client.pem # cert and key only if the server asks for them
  key: /etc/waf/client-key.pem
```

- Messages follow RFC 5424 with the event as JSON after the header, and are sent over TLS 1.2 or later with the framing from RFC 5425. rsyslog reads them with `imtcp`.
- The application name is `waf`, or what `app_name` says. The message ID is the event type and the facility is `local0`.
- The address must match the server's certificate.
- The certificate files are read at every new connection, so a renewed certificate needs no reload.
- If the server does not answer, the WAF keeps trying and sends what it missed afterwards. It keeps the latest 10,000 events in memory, and logs how many were lost if there were more. A restart of the WAF empties the memory.
- Syslog has no receipts, so the last events before a broken connection can be lost. A system that must see every event should also fetch them from the admin API, and skip those with an `id` it already has.
