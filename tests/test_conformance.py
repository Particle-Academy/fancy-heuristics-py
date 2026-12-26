"""Actual shipped loader, exact pin, all server rows and explicit producer exclusions."""

import json
from dataclasses import replace
from typing import Any

import fancy_conformance as shared
import pytest

from fancy_heuristics import Config, EnvelopeError, Heuristics, PathRedactor, Store, cors_headers

PIN = "0.70.0"
# Suite ids are spelled out, so a reader (or a tool) can see which suites this port runs.
SUITES = {
    "heuristics/wire": 28,
    "heuristics/cors": 14,
    "heuristics/heatmap": 7,
    "heuristics/sessions": 7,
    "heuristics/pixel": 13,
    "heuristics/prune": 5,
    "heuristics/paths": 87,
}
ROWS = [(suite.removeprefix("heuristics/"), row) for suite in SUITES for row in shared.cases(suite)]
assert len(ROWS) == 161


def execute_prune(data: dict[str, Any], store: Store) -> dict[str, Any]:
    now = data["now"]
    config = replace(Config(), retention=replace(Config().retention, **data.get("retention", {})))
    engine = Heuristics(store, config=config, clock=lambda: now)
    seed = data["seed"]
    for row in seed["events"]:
        store.append_event(
            {
                "site_key": "suite",
                "event_id": row["id"],
                "kind": row["kind"],
                "path": "/",
                "occurred_at": now - row["ageMs"],
            }
        )
    for row in seed["pings"]:
        store.append_ping(
            {
                "site_key": row["id"],
                "path": "/",
                "style": "badge",
                "mode": "floating",
                "visible": True,
                "pinged_at": now - row["ageMs"],
            }
        )
    for row in seed["sessions"]:
        store.put_session({"site_key": "suite", "session_id": row["id"], "last_event_at": now - row["ageMs"]})
    for row in seed["receipts"]:
        store.put_receipt("suite", row["id"], {"accepted": 1}, now - row["ageMs"])

    def snapshot() -> dict[str, list[str]]:
        return {
            "events": sorted(row["event_id"] for row in store.iter_events()),
            "pings": sorted(row["site_key"] for row in store.pings()),
            "sessions": sorted(row["session_id"] for row in store.sessions()),
            "receipts": sorted(
                row["id"] for row in seed["receipts"] if store.get_receipt("suite", row["id"]) is not None
            ),
        }

    before = snapshot()
    dry = engine.prune(dry_run=True)
    after_dry = snapshot()
    removed = engine.prune()
    return {
        "before": before,
        "dry": dry,
        "afterDry": after_dry,
        "removed": removed,
        "remaining": snapshot(),
        "repeat": engine.prune(),
    }


def execute(surface: str, data: dict[str, Any], store: Store) -> Any:
    limits = replace(Config().limits, **data.get("limits", {}))
    config = replace(Config(), limits=limits, names=tuple(data.get("names", [])))
    engine = Heuristics(store, config=config, clock=lambda: data.get("now", 1717000000000))
    if surface == "paths":
        rule = PathRedactor()
        return rule.path(data["value"]) if data["kind"] == "path" else rule.url(data["value"])
    if surface == "prune":
        return execute_prune(data, store)
    if surface == "pixel":
        responses = []
        for payload in data["requests"]:
            try:
                engine.ping(payload, public=data["operation"] == "public")
                responses.append({"status": 202, "ok": True})
            except EnvelopeError as error:
                responses.append({"status": 422, "validation": sorted(error.fields)})
        return {
            "responses": responses,
            "pings": [
                {
                    wire: ping[key]
                    for wire, key in [
                        ("siteKey", "site_key"),
                        ("style", "style"),
                        ("mode", "mode"),
                        ("visible", "visible"),
                        ("path", "path"),
                        ("ts", "pinged_at"),
                    ]
                }
                for ping in store.pings()
            ],
        }
    if surface == "cors":
        config = replace(config, allowed_origins=tuple(data["allowed_origins"]))
        pairs = cors_headers(data["origin"], config, data["existing_vary"])
        return {"status": 204 if data["method"] == "OPTIONS" else data["downstream_status"], **pairs}
    if surface == "heatmap":
        for event in data["events"]:
            store.append_event({**event, "occurred_at": event["ts"]})
        return engine.heatmap(data["site"], data["path"], data["grid"], data.get("range"))
    responses = []
    leaked = False
    for batch in data["batches"]:
        try:
            body = engine.ingest(batch).to_response()
            assert set(body) == {"ok", "replayed", "accepted", "rejected", "errors"}
            leaked |= any(secret in json.dumps(body) for secret in data.get("secrets", []))
            for error in body["errors"]:
                assert isinstance(error["code"], str) and error["code"]
                if error["code"] not in ["invalid_path", "unknown_name", "invalid_event_id"]:
                    error["code"] = "<nonempty-code>"
            responses.append({"status": 202, **body})
        except EnvelopeError as error:
            responses.append({"status": 422, "validation": sorted(error.fields)})
    if surface == "sessions":
        return {
            "sessions": [
                {
                    "siteKey": s["site_key"],
                    "sessionId": s["session_id"],
                    "actor": s["actor"],
                    "startedAt": s["started_at"],
                    "lastEventAt": s["last_event_at"],
                    "landingPath": s["landing_path"],
                    "exitPath": s["exit_path"],
                    "durationMs": s["duration_ms"],
                    "events": s["events"],
                    "pageviews": s["pageviews"],
                    "isBounce": s["is_bounce"],
                    "lang": s["lang"],
                    "utmSource": s["utm_source"],
                }
                for s in sorted(store.sessions(), key=lambda s: (s["site_key"], s["session_id"]))
            ],
            "storedEvents": len(list(store.iter_events())),
        }
    return {
        "responses": responses,
        "events": [
            {
                "siteKey": e["site_key"],
                "sessionId": e["session_id"],
                "eventId": e["event_id"],
                "schemaVersion": e["schema_version"],
                "name": e["name"],
                "kind": e["kind"],
                "actor": e["actor"],
                "path": e["path"],
                "ts": e["occurred_at"],
                "route": {"name": e["route_name"], "pattern": e["route_pattern"]},
                "title": e["title"],
                "target": {
                    "component": e["component"],
                    "part": e["part"],
                    "instance": e["instance"],
                    "role": e["role"],
                    "name": e["target_name"],
                },
                "props": e["props"],
                "meta": e["meta"],
                "legacy": {"targetId": e["target_id"], "label": e["label"]},
            }
            for e in store.iter_events()
        ],
        "leaked": leaked,
    }


@pytest.mark.parametrize(("surface", "row"), ROWS, ids=[f"{s}/{r['id']}" for s, r in ROWS])
def test_shared_server_cases(store: Store, surface: str, row: dict[str, Any]) -> None:
    assert not row.get("skip", {}).get("python"), "A server row unexpectedly became inapplicable"
    assert shared.equals(execute(surface, row["input"], store), row["expected"])


def test_pinned_surface_inventory_and_explicit_collector_exclusions() -> None:
    assert shared.version() == PIN, "The exact published conformance pin is required"
    print(f"fancy-conformance {shared.version()}")
    for suite, count in SUITES.items():
        assert len(shared.cases(suite)) == count
    rows = shared.cases("heuristics/collector")
    assert len(rows) == 17
    for row in rows:
        reason = row.get("skip", {}).get("python")
        assert isinstance(reason, str) and reason.strip()
        print(f"NOT APPLICABLE heuristics/collector/{row['id']}: {reason}")


def test_missing_suite_is_a_failure() -> None:
    with pytest.raises((FileNotFoundError, RuntimeError)):
        shared.cases("heuristics/missing-required-surface")
