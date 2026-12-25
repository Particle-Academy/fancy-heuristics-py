# Contributing

The contract is the released PHP README and the accepted heuristics suites in
fancy-conformance **0.69.0**. Load them through fancy_conformance; never copy a
loader, generate expected values from this port or silently skip a missing suite.
The browser collector is complementary, not a second server implementation.

Source layout:

- config.py: immutable host-owned limits and retention defaults.
- paths.py: the shared address redaction rule and public helpers.
- core.py: normalization, taxonomy, identities, rollups, heatmaps and pixels.
- stores.py: one transaction protocol, memory and stdlib SQLite stores.
- asgi.py: bounded input, CORS, quota and plain ASGI responses.

Tests come first. Both stores must pass all 161 server fixtures. Print the exact
shared version and each of the 17 collector exclusions. Native tests cover the
additional safety boundaries. Run the mutation controls after changing a guard.

The 161 server cases include 87 path/URL cases, pixels and prune. Install the
exact published pin from PyPI. No development-version override is accepted;
a missing suite remains a failure. Derive route IDs from the raw path, and
redact complete addresses before clipping stored values.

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
