# Using fancy-heuristics

Install `fancy-heuristics` from PyPI. Import `fancy_heuristics`. Python >=3.11;
there are no runtime dependencies. See README for complete examples and limits.

Create a MemoryStore or SQLiteStore, then Heuristics(store, config=Config(...)).
Pass ASGIApp(heuristics) to an ASGI server your application already uses. The
host owns secret provisioning, lifecycle, proxy trust, persistence and scheduling.
Nothing reads .env, database URLs or provider credentials.

Use ingest for public batches, heatmap for density, ping for liveness and prune
for host-scheduled retention. IngestResult.to_response returns the public 202
result. EnvelopeError fields identify a 422 without echoing values. Invalid
events are indexed rejections, not whole-envelope failures.

Use one CORS layer; the default reflects valid allowed origins and permits
credentials. Use a real host-owned secret for ip_hash_key if you need keyed IP
hashes; none means no hash. Never pass raw IP or secrets into custom store rows.

Address redaction defaults to on at ingest, including route patterns, pixel
paths and session referrers. Config(redact=False) explicitly opts out;
Config(secret_words=(... ,)) replaces the announcing-word list. Derive :id
patterns before masking and redact complete values before clipping. This rule
does not inspect labels or arbitrary metadata and does not rewrite history.
For opaque short/lower-case codes, exclude pages in the browser collector and
use Referrer-Policy: no-referrer. See README for the precise limitation.
Do not use a public collector to import history with skew checks disabled.

The package is the server, not a JS collector replacement. GA-style reports,
UA classification and pixel site verification are not included. Do not promise
parity beyond the pinned shared server cases and documented native tests.
