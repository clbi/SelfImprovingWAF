# Design

The WAF is a slim Go container that sits in front of one or more apps. It blocks known attacks, and builds a readable map of each app that learned rules are generated from. Terms are defined in [CONTEXT.md](../CONTEXT.md).

```mermaid
flowchart LR
  T[Normal traffic] --> M[Map of the app]
  S[Scanner] --> M
  M --> P[Rule proposals, replayed against examples]
  P --> R[Active rules, blocking]
  U[App is updated] -->|new scan| S
  U -->|affected learned rules pause| R
```

## Decisions

These are settled by the project owner.

| Topic | Decision |
| --- | --- |
| Foundation | Our own Go code, not built on Caddy |
| Known attacks | Coraza with the OWASP Core Rule Set |
| Purpose | Both protect the app and explain it |
| Approval of rules | Configurable |
| Stored traffic | Real values, with sensitive fields masked |
| What to learn from | All traffic, but only what many independent sources do and what does not look like an attack |
| Scanning | Automatic when an app is added, then regularly. Looks for things such as `/admin` |
| App updates | Detected by the WAF. Affected learned rules only log until they are relearned |

## First version

- **Included:** automatic HTTPS, multiple domains, reload without downtime, redirects and header changes, response compression, load balancing with health checks, static files, admin API
- **Basics:** reverse proxy, configuration file, logging
- **Later:** password protection of pages, HTTP/3

## Assumptions

These are working assumptions, not owner decisions. They can change.

- **Rules:** the approval mode is set per app and defaults to `approve`. Loosening always needs approval, except for the pause after an update.
- **Ranges and lengths:** learned limits get 50% headroom, and numbers that look like identifiers get no range, so that ordinary growth is not blocked. A limit is only proposed once it has stopped growing: at least 20 values, and half of all values seen, must have come since it last moved.
- **Cookies:** one rule per cookie covers the whole app, since browsers send the same cookies to every address. It pauses when an address that uses the cookie changes.
- **Access rules:** a suggested rule allows loopback and private networks unless the app is configured with others.
- **Unreadable requests:** once a learned rule is in force, a request whose fields cannot be read (a body over 64 kB, a malformed query) is blocked where the rule applies. Otherwise padding a request would be a way around it. `trial.undetermined` in the admin API shows how many such requests a proposal has seen.
- **Spelling of addresses:** rules also apply to other spellings that some servers accept, such as `/API//users` or `/admin;x`. Access rules also cover formats such as `/admin.json`.
- **Busy endpoints:** where many visitors are known, up to 8 sources must show something new, or 3 during a week. Apps with few visitors still learn from 3.
- **One visitor's word:** a rule in `auto` mode is held back only when at least 3 independent sources have sent something it would block. A person is notified when a rule has been held back for a week longer than normal.
- **Stored traffic:** values are masked before they are written to disk, and also when the WAF is unsure. Examples are deleted after a configurable time.
- **Scanning:** only apps in the WAF's own configuration are scanned. The scanner only reads, never submits forms, and is rate limited.
- **Updates:** detected by comparing the app's responses over time, or by a deploy signal to the admin API. Someone is notified when rules pause. New script bundles or server versions show on every page, so on their own they pause nothing. A changed form pauses the rules for the address it is sent to. Pages that are one of many, such as `/users/{id}`, only count when their form changes, since visitors decide what is on them.
- **Trusted proxies:** no forwarded address is believed unless the proxy that sent it is listed in `trusted_proxies`. A visitor could otherwise pose as many independent sources.
- **Admin API:** reachable only locally by default. Another system that controls the WAF gets its own token with an access level, gets events as syslog or by polling, optionally with an access log as syslog, and can block addresses for all apps at once, and paths for one app or all.
- **Logs:** the query is never logged, and secrets and personal data in the path are masked by pattern.
- **Visitor limits:** one address can have 512 connections and 512 requests in progress. The number is configurable, and trusted proxies are exempt.
- **Connections:** only WebSocket upgrades are let through, since nothing could be inspected inside h2c. A request body must arrive at 1 kB per second or faster, after 30 seconds, and a visitor who has not received a piece of the answer in 2 minutes is cut off.
- **Certificates from files:** a certificate from another proxy is served until it is due for renewal, and then the WAF gets its own. Wildcards only come from files.
- **Dependencies:** Go's standard library first, and few other libraries.

## Open questions

- How many independent sources are needed before something counts as normal?
- Is a web interface for the map needed in the first version, or is the admin API enough?
- Which app is tested against first?
