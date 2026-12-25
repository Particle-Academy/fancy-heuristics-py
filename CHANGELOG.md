# Changelog

All notable changes are documented here. Before 1.0, breaking changes use a
minor version and say what the host must do.

## [Unreleased]

### Security

- Redact secret-looking event paths, route patterns, pixel paths and session
  referrers before storage. Referrers lose credentials, queries and fragments;
  raw route IDs still derive `:id` before redaction. The policy defaults to on,
  with an explicit `redact` switch and a replaceable `secret_words` list.
- Add shared address cases on both stores and native guards covering every
  event type, late session arrivals and redaction before value clipping.

## [0.1.0] - 2026-12-24

### Added

- Dependency-free Python server core and plain ASGI adapter for wire v1/v2,
  event taxonomy, site-scoped replay identities and indexed event refusals.
- Memory and stdlib SQLite stores with atomic events, receipts and chronological
  session rollups; sparse viewport-normalized heatmaps.
- Credentialed collector CORS, configurable limits and body/throttle guards,
  keyed pixel IP hashes and host-scheduled retention with accurate dry runs.
- Both stores consume the pinned fancy-conformance 0.67.0 server cases;
  native concurrency, rollback, privacy and ASGI checks cover additional guards.
- Memory transactions use changed-entry undo logs, including nested rollback;
  SQLite scans release locks between finite ID-ordered pages.
- Legal repeated HTTP/2 headers are accepted, pixel/import timestamp bounds are
  enforced, callback failures retain a 500 response, and quota windows expire
  incrementally with oldest-window eviction at capacity.

GA-style reports, UA classification and pixel site verification are not included.
