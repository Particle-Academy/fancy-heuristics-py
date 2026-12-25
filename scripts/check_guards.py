"""Remove one guard in isolated source copies; only an actual test failure kills it."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "src" / "fancy_heuristics"


@dataclass(frozen=True)
class Guard:
    name: str
    file: str
    old: str
    new: str
    tests: str
    select: str
    store: str = "both"


GUARDS = [
    Guard(
        "event-address-redaction",
        "core.py",
        '"event_id": identity,\n            "path": self._redactor.path(path),',
        '"event_id": identity,\n            "path": path,',
        "test_paths.py",
        "all_ingest_and_rollup or every_taxonomy or legacy_paths",
    ),
    Guard(
        "pixel-address-redaction",
        "core.py",
        '"visible": payload["visible"],\n            "path": self._redactor.path(path),',
        '"visible": payload["visible"],\n            "path": path,',
        "test_paths.py",
        "pixel_ingest",
    ),
    Guard(
        "supplied-pattern-redaction",
        "core.py",
        "supplied_pattern = self._redactor.path(supplied_pattern)",
        "supplied_pattern = supplied_pattern",
        "test_paths.py",
        "all_ingest_and_rollup or explicit_pattern",
    ),
    Guard(
        "derived-pattern-redaction",
        "core.py",
        "self._redactor.path(pattern)[: limits.max_route_pattern_length]",
        "pattern[: limits.max_route_pattern_length]",
        "test_paths.py",
        "legacy_paths",
    ),
    Guard(
        "raw-id-pattern-derivation",
        "core.py",
        'for segment in path.split("/")',
        'for segment in self._redactor.path(path).split("/")',
        "test_paths.py",
        "pattern_is_derived_from_raw_ids",
    ),
    Guard(
        "referrer-redaction",
        "core.py",
        "raw_referrer = self._redactor.url(raw_referrer)",
        "raw_referrer = raw_referrer",
        "test_paths.py",
        "all_ingest_and_rollup or short_limits",
    ),
    Guard(
        "referrer-before-clipping",
        "core.py",
        "raw_referrer = self._redactor.url(raw_referrer)",
        "raw_referrer = self._redactor.url(raw_referrer[:maximum])",
        "test_paths.py",
        "short_limits",
    ),
    Guard(
        "pattern-before-clipping",
        "core.py",
        "supplied_pattern = self._redactor.path(supplied_pattern)",
        "supplied_pattern = self._redactor.path(supplied_pattern[:limits.max_route_pattern_length])",
        "test_paths.py",
        "explicit_pattern",
    ),
    Guard(
        "address-percent-decoding",
        "paths.py",
        '_decode(segment).split("/")',
        'segment.split("/")',
        "test_paths.py",
        "shared_address_cases",
    ),
    Guard(
        "address-announcing-word",
        "paths.py",
        "after = True",
        "after = False",
        "test_paths.py",
        "shared_address_cases",
    ),
    Guard(
        "address-random-looking-segment",
        "paths.py",
        "if after else _looks_secret(part):",
        "if after else False:",
        "test_paths.py",
        "shared_address_cases",
    ),
    Guard(
        "address-template-placeholder",
        "paths.py",
        "if not part or _PLACEHOLDER.fullmatch(part):",
        "if not part:",
        "test_paths.py",
        "shared_address_cases",
    ),
    Guard(
        "address-custom-words",
        "paths.py",
        "self._secret = frozenset(map(_word, words))",
        "self._secret = frozenset(map(_word, SECRET_WORDS))",
        "test_paths.py",
        "custom_words",
    ),
    Guard(
        "address-explicit-opt-out",
        "paths.py",
        "self._enabled = enabled",
        "self._enabled = True",
        "test_paths.py",
        "opt_out",
    ),
    Guard(
        "memory-batch-cost",
        "stores.py",
        "start = len(self._undo)",
        "copy.deepcopy(self._events)\n            start = len(self._undo)",
        "test_store_boundaries.py",
        "transaction_copy_work and memory",
        "memory",
    ),
    Guard(
        "memory-nested-undo",
        "stores.py",
        "if self._depth == 0:",
        "if True:",
        "test_store_boundaries.py",
        "outer_rollback_undoes_successful_nested and memory",
        "memory",
    ),
    Guard(
        "memory-prune-undo",
        "stores.py",
        "self._remember(restore_collections)",
        "pass",
        "test_store_boundaries.py",
        "outer_rollback_restores_pruned and memory",
        "memory",
    ),
    Guard(
        "legal-repeated-headers",
        "asgi.py",
        "name in ambiguous and name in headers",
        "name in headers",
        "test_http_boundaries.py",
        "legal_repeated",
    ),
    Guard(
        "public-pixel-skew",
        "asgi.py",
        "public=True",
        "public=False",
        "test_http_boundaries.py",
        "public_pixel_time_limits",
    ),
    Guard(
        "timestamp-signed64",
        "core.py",
        "if not INT64_MIN <= value <= INT64_MAX:",
        "if False:",
        "test_http_boundaries.py",
        "trusted_event_import_still",
    ),
    Guard(
        "timestamp-integer-precision",
        "core.py",
        "return _signed_timestamp(value)",
        "return _signed_timestamp(int(float(value)))",
        "test_http_boundaries.py",
        "trusted_event_timestamp_extremes",
    ),
    Guard(
        "sqlite-yield-lock",
        "stores.py",
        "@scan-lock",
        "",
        "test_store_boundaries.py",
        "paused_sqlite_scan_allows",
        "sqlite",
    ),
    Guard(
        "sqlite-scan-ceiling",
        "stores.py",
        'self._connection.execute("SELECT COALESCE(MAX(id),0) FROM events").fetchone()[0]',
        "9223372036854775807",
        "test_store_boundaries.py",
        "scan_excludes_new_ids",
        "sqlite",
    ),
    Guard(
        "sqlite-non-reused-ids",
        "stores.py",
        "@reused-ids",
        "",
        "test_store_boundaries.py",
        "scan_excludes_new_ids",
        "sqlite",
    ),
    Guard(
        "null-route-path-fallback",
        "core.py",
        'route.get("path") if raw_path is None else raw_path',
        'raw.get("path", route.get("path"))',
        "test_http_boundaries.py",
        "null_or_absent_event_path",
    ),
    Guard(
        "error-callback-isolation",
        "asgi.py",
        "            except Exception:\n                pass",
        "            except ValueError:\n                pass",
        "test_http_boundaries.py",
        "error_callback_failure",
    ),
    Guard(
        "quota-incremental-expiry",
        "asgi.py",
        "while self._clients:",
        "self._clients = OrderedDict((key, value) for key, value in self._clients.items() if now < value[0])\n            while self._clients:",
        "test_http_boundaries.py",
        "quota_expiration_work",
    ),
    Guard("quota-oldest-eviction", "asgi.py", "@quota-newest", "", "test_http_boundaries.py", "new_client_evicts"),
    Guard(
        "unicode-metadata",
        "core.py",
        "if not _valid_utf8(key) or (isinstance(item, str) and not _valid_utf8(item)):",
        "if False:",
        "test_native.py",
        "invalid_unicode_metadata",
    ),
    Guard(
        "identity-code-points",
        "core.py",
        "len(identity) > limits.max_key_length",
        'len(identity.encode("utf-8")) > limits.max_key_length',
        "test_native.py",
        "identity_bounds_count_code_points",
    ),
    Guard(
        "heatmap-half-up",
        "core.py",
        '"weight": _weight(count, maximum)',
        '"weight": round(count / maximum, 4)',
        "test_native.py",
        "heatmap_weights_round_half_up",
    ),
    Guard(
        "disjoint-prune-memory",
        "stores.py",
        "@disjoint-memory",
        "",
        "test_native.py",
        "prune_windows and memory",
        "memory",
    ),
    Guard(
        "disjoint-prune-sqlite",
        "stores.py",
        "@disjoint-sqlite",
        "",
        "test_native.py",
        "prune_windows and sqlite",
        "sqlite",
    ),
    Guard(
        "sqlite-unique-event",
        "stores.py",
        "UNIQUE(site_key,event_id)",
        "CHECK(1=1)",
        "test_native.py",
        "store_enforces_event_identity and sqlite",
        "sqlite",
    ),
    Guard(
        "sqlite-unique-receipt",
        "stores.py",
        "PRIMARY KEY(site_key,batch_id)",
        "CHECK(1=1)",
        "test_native.py",
        "store_enforces_receipt_identity and sqlite",
        "sqlite",
    ),
    Guard(
        "batch-replay",
        "core.py",
        "if receipt is not None:",
        "if False and receipt is not None:",
        "test_conformance.py",
        "0007",
    ),
    Guard(
        "event-replay",
        "core.py",
        'if event["event_id"] is not None and self.store.has_event',
        'if False and event["event_id"] is not None and self.store.has_event',
        "test_conformance.py",
        "0008",
    ),
    Guard(
        "exact-event-id",
        "core.py",
        '"event_id": identity,',
        '"event_id": _text(identity, limits.max_key_length),',
        "test_native.py",
        "event_identity_keeps_exact_bytes",
    ),
    Guard(
        "event-id-bound",
        "core.py",
        "if not isinstance(identity, str) or len(identity) > limits.max_key_length:",
        "if False:",
        "test_native.py",
        "overlong_ids_with_a_shared_prefix",
    ),
    Guard(
        "path-privacy",
        "core.py",
        'value = re.split(r"[?#]", raw, maxsplit=1)[0]',
        "value = raw",
        "test_conformance.py",
        "0006",
    ),
    Guard(
        "agent-taxonomy",
        "core.py",
        'if not v2 and kind == "click" and actor == "agent":',
        'if False and not v2 and kind == "click" and actor == "agent":',
        "test_conformance.py",
        "0002",
    ),
    Guard(
        "flat-metadata",
        "core.py",
        "if item is not None and not isinstance(item, (str, int, float, bool)):",
        "if False:",
        "test_conformance.py",
        "0013 or 0016",
    ),
    Guard(
        "unknown-event-name",
        "core.py",
        "if name not in (*CORE_NAMES, *self.config.names):",
        "if False:",
        "test_conformance.py",
        "0010",
    ),
    Guard(
        "zero-based-error-index",
        "core.py",
        'errors.append({"index": index, "code": str(error)})',
        'errors.append({"index": index + 1, "code": str(error)})',
        "test_conformance.py",
        "0010",
    ),
    Guard(
        "cors-origin-reflection",
        "core.py",
        '"allow_origin": [origin] if grant else [],',
        '"allow_origin": ["*"] if grant else [],',
        "test_conformance.py",
        "cors",
    ),
    Guard(
        "cors-credentials",
        "core.py",
        '"allow_credentials": "true" if grant else None,',
        '"allow_credentials": None,',
        "test_conformance.py",
        "cors",
    ),
    Guard(
        "keyed-ip-hash",
        "core.py",
        'hmac.new(hash_key, ip.encode("utf-8"), hashlib.sha256).hexdigest()',
        'hashlib.sha256(ip.encode("utf-8")).hexdigest()',
        "test_native.py",
        "pixel_hmac",
    ),
    Guard("no-raw-ip", "core.py", '"ip_hash": hashed,', '"ip_hash": hashed, "ip": ip,', "test_native.py", "pixel_hmac"),
    Guard(
        "pixel-path-privacy",
        "core.py",
        'path = re.split(r"[?#]", payload["path"], maxsplit=1)[0] or "/"',
        'path = payload["path"]',
        "test_native.py",
        "pixel_hmac or pixel_query_only",
    ),
    Guard(
        "memory-atomicity",
        "stores.py",
        "@transaction:MemoryStore",
        "",
        "test_native.py",
        "mid_batch_fault and memory",
        "memory",
    ),
    Guard(
        "sqlite-atomicity",
        "stores.py",
        "@transaction:SQLiteStore",
        "",
        "test_native.py",
        "mid_batch_fault and sqlite",
        "sqlite",
    ),
    Guard("dry-run-is-read-only", "stores.py", "if not dry_run:", "if True:", "test_native.py", "prune_windows"),
    Guard("strict-retention-boundary", "stores.py", "@retention-boundary", "", "test_native.py", "prune_windows"),
    Guard(
        "streamed-body-byte-cap",
        "asgi.py",
        "if len(body) + len(chunk) > config.max_body_bytes:",
        "if False:",
        "test_asgi.py",
        "body_limit_counts_chunks",
    ),
    Guard(
        "declared-body-byte-cap",
        "asgi.py",
        "if len(digits) > len(bound) or (len(digits) == len(bound) and digits > bound):",
        "if False:",
        "test_asgi.py",
        "declared_oversize",
    ),
    Guard(
        "body-chunk-cap",
        "asgi.py",
        "if chunks > config.max_body_chunks:",
        "if False:",
        "test_asgi.py",
        "body_chunk_count_limit",
    ),
    Guard(
        "json-depth",
        "asgi.py",
        "_json_depth(body, config.max_json_depth)",
        "pass",
        "test_asgi.py",
        "json_depth_disconnect",
    ),
    Guard(
        "duplicate-json-keys",
        "asgi.py",
        "object_pairs_hook=_object, ",
        "",
        "test_asgi.py",
        "duplicate_keys_in_an_otherwise_valid",
    ),
    Guard(
        "body-deadline",
        "asgi.py",
        "async with asyncio.timeout(config.body_timeout_seconds):",
        "if True:",
        "test_asgi.py",
        "total_body_deadline",
    ),
    Guard(
        "peer-address-trust",
        "asgi.py",
        "ip = str(client[0]) if isinstance(client, (list, tuple)) and client else None",
        'ip = headers.get("x-forwarded-for")',
        "test_asgi.py",
        "pixel_ip_comes_from_scope",
    ),
    Guard(
        "throttle-admission",
        "asgi.py",
        'if not self._admit(ip or "unknown"):',
        "if False:",
        "test_asgi.py",
        "cors_on_success_envelope_and_throttle",
    ),
    Guard(
        "throttle-client-cap",
        "asgi.py",
        "if len(self._clients) >= config.throttle_max_clients:",
        "if False:",
        "test_asgi.py",
        "throttle_capacity",
    ),
]


def mutate(source: str, guard: Guard) -> str:
    if guard.old == "@scan-lock":
        tree = ast.parse(source)
        cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "SQLiteStore")
        method = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "iter_events")
        first = (
            method.body[1]
            if isinstance(method.body[0], ast.Expr) and isinstance(method.body[0].value, ast.Constant)
            else method.body[0]
        )
        lines = source.splitlines(keepends=True)
        assert method.end_lineno is not None
        lines[first.lineno - 1 : method.end_lineno] = [
            "        with self._lock:\n",
            *["    " + line for line in lines[first.lineno - 1 : method.end_lineno]],
        ]
        return "".join(lines)
    if guard.old == "@reused-ids":
        assert source.count("INTEGER PRIMARY KEY AUTOINCREMENT") == 2
        return source.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "INTEGER PRIMARY KEY")
    if guard.old == "@quota-newest":
        assert source.count("popitem(last=False)") == 2
        return source.replace("popitem(last=False)", "popitem(last=True)")
    if guard.old == "@disjoint-memory":
        old = 'if e["id"] not in pointer and e["occurred_at"] < cutoffs["events"]'
        assert old in source
        return source.replace(old, 'if e["occurred_at"] < cutoffs["events"]')
    if guard.old == "@disjoint-sqlite":
        old = "occurred_at < ? AND NOT(kind='pointer' AND occurred_at < ?)"
        args = '(cutoffs["events"], cutoffs["pointer"])'
        assert old in source and args in source
        return source.replace(old, "occurred_at < ?").replace(args, '(cutoffs["events"],)')
    if guard.old.startswith("@transaction:"):
        owner = guard.old.split(":")[1]
        tree = ast.parse(source)
        cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == owner)
        method = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "transaction")
        lines = source.splitlines(keepends=True)
        start = min([method.lineno, *(node.lineno for node in method.decorator_list)]) - 1
        assert method.end_lineno is not None
        lines[start : method.end_lineno] = [
            "    @contextmanager\n    def transaction(self) -> Iterator[None]:\n        with self._lock:\n            yield\n"
        ]
        return "".join(lines)
    if guard.old == "@retention-boundary":
        assert "< cutoffs[" in source and " < ?" in source
        return source.replace("< cutoffs[", "<= cutoffs[").replace(" < ?", " <= ?")
    count = source.count(guard.old)
    assert count == (2 if guard.name == "dry-run-is-read-only" else 1), (guard.name, count)
    return source.replace(guard.old, guard.new)


def run_tests(
    directory: Path, arguments: list[str], env: dict[str, str], timeout: float
) -> tuple[int, str, list[ET.Element]]:
    xml = directory / "junit.xml"
    process = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "--junitxml=" + str(xml),
            "--basetemp=" + str(directory / "pytest"),
            *arguments,
        ],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
    )
    output = process.stdout.decode("utf-8", errors="replace")
    assert xml.is_file(), output
    tree = ET.parse(xml)
    assert not list(tree.iter("error")), "A collection/fixture error is not a killed guard: " + output
    cases = list(tree.iter("testcase"))
    assert cases and not list(tree.iter("skipped")), "An empty/skipped selection proves nothing"
    return process.returncode, output, cases


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("guard-results.json"))
    parser.add_argument("--timeout", type=float, default=120)
    parser.add_argument("--conformance-dev-version", help="Explicit unreleased shared-suite wheel metadata version")
    args = parser.parse_args()
    assert args.timeout > 0
    original = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in PACKAGE.glob("*.py")}
    results = []
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    with tempfile.TemporaryDirectory(prefix="heuristics-guards-") as temporary:
        scratch = Path(temporary).resolve()
        assert scratch.is_relative_to(Path(tempfile.gettempdir()).resolve())
        control = scratch / "control"
        control.mkdir()
        env["PYTHONPATH"] = str(ROOT / "src")
        shared_args = (
            ["--conformance-dev-version=" + args.conformance_dev_version] if args.conformance_dev_version else []
        )
        code, output, cases = run_tests(control, ["tests", *shared_args], env, args.timeout)
        assert code == 0 and not any(list(case) for case in cases), output
        control_count = len(cases)
        for guard in GUARDS:
            target = scratch / guard.name
            package = target / "src" / "fancy_heuristics"
            shutil.copytree(PACKAGE, package)
            path = package / guard.file
            edited = mutate(path.read_text(), guard)
            ast.parse(edited)
            path.write_text(edited)
            env["PYTHONPATH"] = str(target / "src")
            check = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import pathlib,sys,fancy_heuristics; assert pathlib.Path(fancy_heuristics.__file__).resolve().is_relative_to(pathlib.Path(sys.argv[1]).resolve())",
                    str(target),
                ],
                env=env,
                capture_output=True,
            )
            assert check.returncode == 0, "Mutant package did not import from the isolated copy"
            code, output, cases = run_tests(
                target, ["tests/" + guard.tests, "-k", guard.select, *shared_args], env, args.timeout
            )
            failures = [case.attrib["name"] for case in cases if case.find("failure") is not None]
            assert code == 1 and failures, "SURVIVED " + guard.name + "\n" + output
            if guard.store == "both":
                assert any("memory" in name for name in failures), (guard.name, "memory not caught")
                assert any("sqlite" in name for name in failures), (guard.name, "sqlite not caught")
            results.append({"guard": guard.name, "killed": True, "failed_tests": failures, "tests_run": len(cases)})
            print(f"KILLED {guard.name}: {len(failures)}/{len(cases)} tests failed", flush=True)
    assert original == {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in PACKAGE.glob("*.py")}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(
            {
                "control_tests": control_count,
                "killed": len(results),
                "guards": results,
                "original_source_unchanged": True,
            },
            indent=2,
        )
        + "\n"
    )
    print(f"All {len(results)} guards caught; original source unchanged.")


if __name__ == "__main__":
    main()
