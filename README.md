# Fancy Heuristics for Python

The framework-free server half of Fancy's interaction analytics: wire v1/v2
ingestion, replay identities, chronological sessions, sparse heatmaps, pixel
pings and retention. Python >=3.11. **No runtime dependencies.** The browser
collector remains `@particle-academy/fancy-heuristics-js`; this is not its port.

## Install and use

```bash
pip install fancy-heuristics
```

```python
from fancy_heuristics import ASGIApp, Config, Heuristics, SQLiteStore

store = SQLiteStore("analytics.sqlite")
analytics = Heuristics(store, config=Config(ip_hash_key=b"a-host-owned-secret"))
app = ASGIApp(analytics)  # give this object to your existing ASGI server

result = analytics.ingest(
    {
        "siteKey": "my-site",
        "sessionId": "session-one",
        "schemaVersion": 2,
        "batchId": "batch-one",
        "events": [{"eventId": "event-one", "name": "ui.view", "path": "/home"}],
    }
)
assert result.accepted == 1
```

The host owns the database path, secrets, ASGI server and lifecycle. Close the
store when the application shuts down, or use `with SQLiteStore(path) as store`.
`MemoryStore` has the same protocol and is useful for ephemeral workloads and
tests. No environment variables or database URLs are read by this package.
There is no bundled HTTP server or scheduler.

## HTTP and wire behavior

`POST /heuristics/collect` accepts `{siteKey, sessionId?, schemaVersion?,
batchId?, events, context?}`. Wire v1 kinds remain accepted; wire v2 adds names,
event identity, route/title/target fields and flat scalar properties. A batch
replay returns its first result without writing, with `replayed: true`. Event
identity is unique per site, including across batches.

Event IDs within the key bound are kept exactly, including whitespace, case
and Unicode. Missing/null/empty event IDs mean no identity. Non-string or
overlong IDs reject that event as `invalid_event_id`; identities are never
truncated. Invalid site/session/batch envelope keys reject the whole batch.

The response is `{ok, replayed, accepted, rejected, errors:[{index,code}]}`
with status 202. An invalid envelope returns 422. An invalid event is rejected
by its original zero-based index while valid neighbors are stored. Diagnostics
never echo submitted values. Both stores transact the events, receipt and
session rollup together; SQLite serializes concurrent writers with
`BEGIN IMMEDIATE` and unique site/identity constraints.
Memory transactions journal changed entries, including nested savepoints;
ingestion does not copy the stored event history.

v1 pageview/click/dwell/scroll/pointer map to ui.view/ui.activate/engage.time/
engage.scroll/pointer.sample. Agent clicks become agent.act, or agent.tool
when `meta.via == "relay"`, stored as kind agent. Legacy labels become
`props.legacy_label`, never a structured target name. Use `Config(names=(... ,))`
to register additional well-formed event names.

Paths drop query strings and fragments. Page titles belong to ui.view only.
Address redaction is on by default for event paths, route patterns, pixel
paths and first-seen session referrers. Landing and exit paths use those same
redacted event values. A secret-looking segment becomes `:token`; referrers
also lose credentials, query strings and fragments. Plain numbers, ordinary
words and route placeholders remain readable. Route `:id` patterns are derived
from the original path before redaction. Raw input bounds still apply.

```python
from fancy_heuristics import Config, PathRedactor

policy = PathRedactor()
assert policy.path("/reset-password/made-up-code") == "/reset-password/:token"
# A custom list replaces the default announcing words; random-looking values
# are still redacted. Config(redact=False) explicitly disables the rule.
config = Config(secret_words=("coupon", "reset-password", "invite"))
```

Random codes made only of lower-case letters, or shorter than 12 characters,
look like ordinary names unless a telling word comes before them. Exclude
such pages in the browser collector with `excludePaths`, and send
`Referrer-Policy: no-referrer` on them. Server-side redaction cannot remove an
address from an HTTP header already received. Do not put secrets in event
labels, titles, arbitrary metadata or user-agent strings: these are not path
fields and this rule does not inspect them. Existing stored history is not
rewritten. With `Config(redact=False)`, the host takes responsibility for raw
addresses and referrers.

Metadata/properties accept flat string/number/boolean/null values, never nested
values. Event times accept epoch milliseconds or ISO 8601; an omitted time uses
the current clock. Public skew checking is on by default. Trusted imports may
explicitly use `ingest(payload, public=False)`; this does not disable other
validation or identities.
Trusted imports still enforce signed 64-bit timestamp representation, including
the exact integer extremes; they cannot pass an unrepresentable time to a store.

JSON POSTs require application/json. Malformed UTF-8/JSON, duplicate keys,
nonfinite numbers, excessive depth/chunks and partial bodies fail before
storage. Body-byte limits apply while chunks arrive, not just to Content-Length.
Unexpected store faults roll back and return a generic 500. An optional
`ASGIApp(..., on_error=callback)` lets the host receive the exception privately.
A callback failure cannot prevent the generic 500 response. Repeated unread
headers such as HTTP/2 cookie fields are ignored. Repeats of origin,
content-length, content-type or access-control-request-headers are ambiguous
and refused; the first user-agent value is used.

## CORS and limits

OPTIONS short-circuits with 204 before reading a body or consuming throttle
quota. Allowed origins are reflected once, including with the default wildcard
configuration, with credentials true and Vary: Origin. Absent, denied, empty
and literal-star request origins receive no CORS grant. Error responses keep
the same policy. Disable `cors_enabled` when your host already owns CORS; use
one active layer.

All limits are explicit immutable configuration values. Use `dataclasses.replace`
to override Config, Limits or Retention. The ingestion defaults match PHP:
500 events/batch, 128-character keys, 255-character paths, 120-character legacy
labels, 16 metadata keys, 2048 compact ASCII/slash-escaped JSON metadata bytes,
coordinates up to 100000, scroll 0..100, dwell up to one hour, one day future
and 30 days past timestamp skew. Title/target/route/UA bounds are also in Limits.

Python adapter defaults, separate from PHP's web-server configuration: 1 MiB
body, 1024 body chunks, JSON depth 64 and 30 seconds total body-read time.
The default per-process throttle is 120 POSTs per client per 60 seconds, with
at most 10000 live client buckets; set throttle_requests=0 to disable it.
Quota is shared by the two routes within an app instance. OPTIONS is exempt.
For a multi-process deployment use the host's shared limiter and disable this
local one. Client buckets use an ephemeral keyed digest, not raw IP text.
Expired windows are removed incrementally; a full cache evicts the oldest
window to admit a new client. Behind a proxy without trusted client addresses,
all visitors share the proxy's quota.

SQLite's busy timeout (30 seconds) and scan/prune page size (1000) are constructor
options. Scans release the lock between ID-ordered pages. The ID ceiling is
captured on first advance: later IDs are excluded; rows pruned before a page
is fetched are skipped, while already buffered rows may still be yielded.
This is not a single historical snapshot. New databases use non-reused IDs.
Heatmap grid size defaults to 24; an explicit grid is at least one.

## Queries, pixels and retention

`analytics.heatmap(site, path, grid=None, time_range=None)` streams pointer/click
samples through each sample's own viewport. It returns sparse cells sorted by
(y,x), with weight round(count/max,4). Agent activity is not click density.
Session rollups follow timestamps, including late arrivals: an earlier beacon
can correct landing/start without replacing a newer exit/actor. First-seen
context survives. Bounce is <=1 pageview and <=1 other event.

`POST /heuristics/pixel` or `analytics.ping(...)` stores a pixel liveness record.
The HTTP pixel route applies the same inclusive past/future skew bounds as
events and returns 422 on ts outside them. The core ping method is trusted
for imports by default (or use public=True explicitly); all paths enforce the
signed 64-bit timestamp range.
IP hashes are HMAC-SHA256 under `ip_hash_key`; without a key no hash is stored.
Raw IPs and keys never enter either store. The HTTP adapter uses the ASGI peer
address, ignoring forwarded-IP headers. If you trust a proxy, configure that
trust in your ASGI server. Rotation deliberately changes hashes. Pixel paths
also drop queries/fragments; query-only paths become `/` and overlong paths
are refused.

The host schedules `analytics.prune(dry_run=True)` and `analytics.prune()`.
Defaults: events 90 days, pointer samples 14, pings 90, sessions 395 by last
activity, replay receipts 7. Boundaries are strict older-than. Classes are
disjoint, so dry-run and deletion counts agree whichever pointer/event window
is shorter. Sessions may outlive their raw events. Pruning receipts eventually
expires batch-replay memory; event identity persists while its raw event does.

## Proven coverage and exclusions

The release dependency remains pinned to **fancy-conformance 0.67.0** until the
next shared suite is published. The address-policy work is also checked against
the explicitly identified local successor wheel: 161 server cases on each
store, including all 87 address cases. This is development evidence, not a
claim that an unpublished shared-suite version can be installed from PyPI.
The 17 JS collector cases are listed explicitly as not applicable, never counted
as passes. Native tests cover keyed hashes, prune boundaries, simultaneous
SQLite identities, injected mid-batch failures and ASGI body guards. Guard
mutations must make their corresponding tests fail.

Not included yet: GA-style reports, User-Agent classification, pixel site
registration/fetch/verification and a browser emitter. This version does not
claim those surfaces or full PHP parity. It stores the bounded request UA but
does not classify it. Referrer/host, all five UTM fields, language, timezone
and screen dimensions are retained as bounded first-seen context; DPR is not
persisted. Context strings default to the PHP column bound of 255 characters;
the bound is configurable. Acquisition/audience reports are not implemented.
