# Changelog

All notable changes are documented here. Before 1.0, breaking changes use a
minor version and say what the host must do.

## [Unreleased]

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

GA-style reports, UA classification and pixel site verification are not included.
