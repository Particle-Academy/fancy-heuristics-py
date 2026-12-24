"""Actual shipped loader, exact pin, all server rows and explicit producer exclusions."""

import json
from dataclasses import replace
from typing import Any

import fancy_conformance as shared
import pytest

from fancy_heuristics import Config, EnvelopeError, Heuristics, Store, cors_headers

PIN = "0.67.0"
SURFACES = {"wire": 20, "cors": 14, "heatmap": 7, "sessions": 7}
assert shared.version() == PIN
ROWS = [(surface, row) for surface in SURFACES for row in shared.cases("heuristics/" + surface)]
assert len(ROWS) == 48


def execute(surface: str, data: dict[str, Any], store: Store) -> Any:
    limits = replace(Config().limits, **data.get("limits", {}))
    config = replace(Config(), limits=limits, names=tuple(data.get("names", [])))
    engine = Heuristics(store, config=config, clock=lambda: data.get("now", 1717000000000))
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
                if error["code"] not in ["invalid_path", "unknown_name"]:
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
    print(f"fancy-conformance {shared.version()}")
    for surface, count in SURFACES.items():
        assert len(shared.cases("heuristics/" + surface)) == count
    rows = shared.cases("heuristics/collector")
    assert len(rows) == 17
    for row in rows:
        reason = row.get("skip", {}).get("python")
        assert isinstance(reason, str) and reason.strip()
        print(f"NOT APPLICABLE heuristics/collector/{row['id']}: {reason}")


def test_missing_suite_is_a_failure() -> None:
    with pytest.raises((FileNotFoundError, RuntimeError)):
        shared.cases("heuristics/missing-required-surface")
