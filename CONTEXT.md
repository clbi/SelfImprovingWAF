# SelfImprovingWAF

A slim web application firewall that learns the apps it protects and explains what it has learned.

## Language

**App**: One protected application, identified by its domains. Each app has its own map and rule set. _Avoid_: site, service, tenant.

**Upstream**: One running copy of an app that the WAF forwards traffic to. _Avoid_: backend, origin.

**Map**: The readable description of an app: its endpoints, fields and behaviour. Learned rules are generated from it. _Avoid_: model, profile, schema.

**Endpoint**: A method plus a path template in the map, such as `POST /orders/{id}`. _Avoid_: route, page.

**Example**: A stored request from real traffic, with sensitive fields masked. _Avoid_: sample, log entry.

**Finding**: Something the scanner discovered, such as an open `/admin`. A finding is never counted as normal traffic.

**Core rules**: The OWASP Core Rule Set, run by Coraza against known attacks. Always on, and never paused by learning.

**Learned rule**: A rule generated from the map, describing what normal requests to an endpoint look like.

**Access rule**: A rule that restricts who may reach an endpoint, usually suggested from a finding.

**Proposal**: A learned or access rule that is not enforced yet.

**Approval mode**: The per-app setting that decides whether a proposal needs a person's approval (`approve`) or may activate itself (`auto`).

**Tighten / loosen**: A change that blocks more / lets more through.

**Pause**: An enforced learned rule switched to logging only, because its endpoint changed in an app update.

**Replay**: Testing a proposal against stored examples to see what it would have blocked.
