# Contributing

The contract is the released PHP README and the accepted heuristics suites in
fancy-conformance **0.67.0**. Load them through fancy_conformance; never copy a
loader, generate expected values from this port or silently skip a missing suite.
The browser collector is complementary, not a second server implementation.

Source layout:

- config.py: immutable host-owned limits and retention defaults.
- core.py: normalization, taxonomy, identities, rollups, heatmaps and pixels.
- stores.py: one transaction protocol, memory and stdlib SQLite stores.
- asgi.py: bounded input, CORS, quota and plain ASGI responses.

Tests come first. Both stores must pass all 48 server fixtures. Print the exact
shared version and each of the 17 collector exclusions. Native tests cover the
additional safety boundaries. Run the mutation controls after changing a guard.

The address-policy successor adds 161 server cases per store, including 87
path/URL cases, pixels and prune. Until it is released, local validation must
identify the actual wheel metadata version explicitly with
`pytest --conformance-dev-version=<version>` and
`scripts/check_guards.py --conformance-dev-version=<version>`; record the
shared commit and wheel hash in the private receipt. Do not relabel a wheel or
pin an unpublished version. Without that development flag, the exact released
pin is required; a missing suite remains a failure. Update the release pin and
these instructions only after the successor is available on PyPI.

```bash
python -m venv .venv
python -m pip install . --group dev
python -m pytest -s
python -m ruff check .
python -m ruff format --check .
python -m mypy
python scripts/check_guards.py
python -m build
python scripts/check_artifacts.py
```

Use the virtual environment's Python for every command. Packaging checks must
install the built wheel in a clean environment without dependencies and import
it outside the checkout. Keep the full MIT licence and py.typed in artifacts.
Do not add a runtime dependency. Report PHP/README disagreements for a decision;
do not reproduce a bug as parity.

Approved corrections in this version: pixel path privacy strips query/fragment
and maps an empty remaining path to `/`; prune classes are disjoint and dry-run
counts match deletion counts in either retention-window order. SQLite events,
receipt and rollup stay in one transaction. BEGIN IMMEDIATE and unique identity
constraints guard independent writers. Existing histories are never silently
rewritten to make a test pass.

Memory rollback journals only changed entries; its tests count copied rows at
zero and 5000 stored events rather than relying on timing. Nested savepoints
must survive both inner and outer failures. SQLite scans have a start-ID ceiling
and release the lock between bounded pages. Do not hold a generator lock over a
yield. Public pixel times have skew bounds; trusted imports still fit signed64.
