# The map

`internal/appmap` learns an app from its traffic and keeps the result as a map that people and rules can read. Terms are defined in [CONTEXT.md](../CONTEXT.md).

## What is learned

- **Endpoints:** method and path template, such as `GET /users/{id}`. Ids, dates, e-mail addresses and tokens become placeholders. When more than 30 addresses differ in one segment only, that segment becomes `{name}`. Addresses that only one or two visitors have asked for do not count towards the 30.
- **Fields:** in the path, query, form, JSON body and cookies. For each: how often it is sent, what it looks like, its length, its range and real values.
- **Behaviour:** status codes, media types, redirects, credentials, body size and response time.

## What counts as normal

A fact is _confirmed_ once 3 independent sources have shown it. An endpoint is _learned_ when it is confirmed and has had 20 accepted requests. Both numbers are configurable. A source is a visitor's network: a /24 for public IPv4, a /48 for public IPv6, and a single address on private networks. An app with a single user needs a lower number, because all its traffic comes from one source. When the WAF is behind another proxy, list that proxy in `trusted_proxies`, or all visitors count as one source.

On an endpoint that many use, a few sources are not enough to make a new field, kind of value or media type normal. Up to 8 are then needed: a quarter of the endpoint's known sources, of which at most 32 are counted. Otherwise someone with a VPN could teach the WAF that an attack is normal. Something that only a few do is still confirmed once 3 sources have shown it and it has gone on for a week. Apps with few visitors are not affected.

Ranges and lengths only move when enough sources have reached them, so one visitor who sends extreme values changes nothing.

Nothing is learned from requests that

- the app answered with an error,
- the core rules flagged, or that look like an attack,
- apps may read in different ways, such as a malformed query or a body over 64 kB, or that have more than 64 path segments or names over 256 bytes.

Findings from the scanner are on the map, but never count as traffic.

## What is stored

Everything is in one file for each app, `map.json`, readable only by the WAF's user. It holds the map and up to 50 examples for each endpoint.

- Values are masked when the name of the field or the value itself looks sensitive, in Swedish or English, and when they are long or random-looking. Cookies are always masked. Only the kind and a rounded-up length are kept.
- Addresses and field names that are not confirmed are never written, since a visitor may have put anything in them. They are learned from the start after a restart.
- Sources are stored as salted hashes. They tell visitors apart, but someone who has the file could still work out which network a hash belongs to.
- Examples and values are deleted 30 days after they were last seen.

Masking is by pattern, so personal data in an unexpected field with an ordinary-looking value can be stored.

## After an app update

`Relearn` starts over for the endpoints that changed. They stay on the map as _relearning_ until they are learned again.
