import hashlib
import hmac
import json
import sqlite3
from dataclasses import replace

import pytest

from fancy_heuristics import Config, EnvelopeError, Heuristics, Store
from tests.helpers import DAY, NOW, batch


@pytest.mark.parametrize("ip", ["192.0.2.17", "2001:db8::17"])
def test_pixel_hmac_never_persists_raw_ip(store: Store, ip: str) -> None:
    engine = Heuristics(store, config=replace(Config(), ip_hash_key=b"private-key"), clock=lambda: NOW)
    row = engine.ping(
        {
            "siteKey": "a",
            "style": "badge",
            "mode": "floating",
            "visible": True,
            "path": "/p?token=secret#private",
            "ts": NOW,
        },
        ip=ip,
    )
    assert row["ip_hash"] == hmac.new(b"private-key", ip.encode(), hashlib.sha256).hexdigest()
    assert row["path"] == "/p"
    assert ip not in json.dumps(store.pings())
    assert "private-key" not in json.dumps(store.pings())
    assert "secret" not in json.dumps(store.pings())


def test_pixel_no_key_no_hash_and_rotation(store: Store) -> None:
    payload = {"siteKey": "a", "style": "badge", "mode": "floating", "visible": True, "path": "/"}
    plain = Heuristics(store, clock=lambda: NOW).ping(payload, ip="192.0.2.1")
    assert plain["ip_hash"] is None
    a = Heuristics(store, config=replace(Config(), ip_hash_key=b"one"), clock=lambda: NOW).ping(payload, ip="192.0.2.1")
    b = Heuristics(store, config=replace(Config(), ip_hash_key=b"two"), clock=lambda: NOW).ping(payload, ip="192.0.2.1")
    assert a["ip_hash"] != b["ip_hash"]


def test_prune_windows_boundaries_dry_run_and_no_double_count(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    for index, (age, kind) in enumerate(
        [(91, "pointer"), (15, "pointer"), (14, "pointer"), (91, "pageview"), (90, "pageview")]
    ):
        store.append_event(
            {"site_key": "a", "path": "/", "kind": kind, "occurred_at": NOW - age * DAY, "event_id": str(index)}
        )
    for age in [91, 90]:
        store.append_ping({"site_key": "a", "pinged_at": NOW - age * DAY, "ip_hash": None})
    for age in [396, 395]:
        store.put_session({"site_key": "a", "session_id": str(age), "last_event_at": NOW - age * DAY})
    for age in [8, 7]:
        store.put_receipt("a", str(age), {"accepted": 1}, NOW - age * DAY)
    expected = {"pointer": 2, "events": 1, "pings": 1, "sessions": 1, "receipts": 1}
    assert engine.prune(dry_run=True) == expected
    assert len(list(store.iter_events())) == 5
    assert engine.prune() == expected
    assert len(list(store.iter_events())) == 2
    assert len(store.pings()) == len(store.sessions()) == 1
    assert store.get_receipt("a", "7") == {"accepted": 1}
    assert engine.prune() == {key: 0 for key in expected}


def test_retention_and_non_shared_limits_are_configurable(store: Store) -> None:
    config = Config()
    config = replace(
        config,
        retention=replace(config.retention, events_days=1, pointer_days=1),
        limits=replace(config.limits, max_title_length=3, max_target_name_length=2, max_name_length=10),
    )
    engine = Heuristics(store, config=config, clock=lambda: NOW)
    value = batch()
    value["events"][0].update(title="long title", target={"component": "button", "name": "save"})
    engine.ingest(value)
    saved = next(store.iter_events())
    assert saved["title"] == "lon" and saved["target_name"] == "sa"
    with pytest.raises(EnvelopeError):
        engine.ingest({"siteKey": "X" * 129, "events": value["events"]})
    store.append_event({"site_key": "a", "path": "/", "kind": "pageview", "occurred_at": NOW - DAY - 1})
    assert engine.prune()["events"] == 1


def test_prune_when_raw_window_is_shorter_than_pointer_window(store: Store) -> None:
    config = replace(Config(), retention=replace(Config().retention, events_days=7, pointer_days=14))
    engine = Heuristics(store, config=config, clock=lambda: NOW)
    for index, age in enumerate([15, 10, 7]):
        store.append_event(
            {"site_key": "a", "path": "/", "kind": "pointer", "event_id": str(index), "occurred_at": NOW - age * DAY}
        )
    expected = {"pointer": 1, "events": 1, "pings": 0, "sessions": 0, "receipts": 0}
    assert engine.prune(dry_run=True) == expected
    assert engine.prune() == expected
    assert len(list(store.iter_events())) == 1


def test_pixel_query_only_and_path_limit(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    payload = {"siteKey": "a", "style": "badge", "mode": "floating", "visible": True, "path": "?secret=1"}
    assert engine.ping(payload)["path"] == "/"
    with pytest.raises(EnvelopeError):
        engine.ping({**payload, "path": "/" + "X" * 255})


@pytest.mark.parametrize("phase", ["event", "session", "receipt"])
def test_mid_batch_fault_rolls_back_everything(store: Store, monkeypatch: pytest.MonkeyPatch, phase: str) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    engine.ingest(batch(event_id="prior", batch_id="prior"))
    before = (list(store.iter_events()), store.sessions(), store.get_receipt("site-a", "prior"))
    method = {"event": "append_event", "session": "put_session", "receipt": "put_receipt"}[phase]
    original = getattr(store, method)

    def fail_after_write(*args: object, **kwargs: object) -> None:
        original(*args, **kwargs)
        raise RuntimeError("injected mid-batch write failure")

    monkeypatch.setattr(store, method, fail_after_write)
    with pytest.raises(RuntimeError, match="injected"):
        engine.ingest(batch())
    assert (list(store.iter_events()), store.sessions(), store.get_receipt("site-a", "prior")) == before
    assert store.get_receipt("site-a", "batch-a") is None


def test_reads_cannot_mutate_the_stored_state(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    result = engine.ingest(batch())
    result.to_response()["accepted"] = 999
    next(store.iter_events())["path"] = "/tampered"
    store.sessions()[0]["events"] = 999
    assert engine.ingest(batch()).accepted == 1
    assert next(store.iter_events())["path"] == "/"
    assert store.sessions()[0]["events"] == 1


def test_event_identity_keeps_exact_bytes(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    assert engine.ingest(batch(event_id="  exact id  ", batch_id="one")).accepted == 1
    assert engine.ingest(batch(event_id="exact id", batch_id="two")).accepted == 1
    assert [event["event_id"] for event in store.iter_events()] == ["  exact id  ", "exact id"]


@pytest.mark.parametrize("identity", ["Z" * 129, ["not", "a", "string"]])
def test_invalid_event_identity_is_indexed_refusal(store: Store, identity: object) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    value = batch()
    value["events"][0]["eventId"] = identity
    result = engine.ingest(value)
    assert result.accepted == 0 and result.rejected == 1
    assert result.to_response()["errors"][0]["index"] == 0
    assert list(store.iter_events()) == [] and store.sessions() == []


@pytest.mark.parametrize("identity", [None, "", "absent"])
def test_empty_or_absent_identity_remains_unidentified(store: Store, identity: object) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    value = batch()
    if identity == "absent":
        del value["events"][0]["eventId"]
    else:
        value["events"][0]["eventId"] = identity
    assert engine.ingest(value).accepted == 1
    assert next(store.iter_events())["event_id"] is None


def test_overlong_ids_with_a_shared_prefix_are_both_invalid_not_duplicates(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    value = batch()
    value["events"] = [{**value["events"][0], "eventId": "P" * 128 + suffix} for suffix in ["A", "B"]]
    result = engine.ingest(value)
    assert result.accepted == 0 and result.rejected == 2
    assert result.errors == ({"index": 0, "code": "invalid_event_id"}, {"index": 1, "code": "invalid_event_id"})
    assert list(store.iter_events()) == []


@pytest.mark.parametrize(
    "event",
    [None, [], {"kind": []}, {"kind": {}}, {"name": []}, {"kind": "click", "path": "/", "ts": NOW, "x": float("nan")}],
)
def test_malformed_event_is_rejected_without_aborting_batch(store: Store, event: object) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    value = batch()
    value["events"].insert(0, event)
    result = engine.ingest(value)
    assert result.accepted == 1 and result.rejected == 1
    assert result.errors[0]["index"] == 0


def test_invalid_json_scalars_cannot_enter_either_store(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    value = batch()
    value["events"][0]["props"] = {"bad": float("inf")}
    assert engine.ingest(value).rejected == 1


def test_store_enforces_event_identity_independently(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    engine.ingest(batch())
    event = next(store.iter_events())
    with pytest.raises((ValueError, sqlite3.IntegrityError)), store.transaction():
        store.append_event(event)
    assert len(list(store.iter_events())) == 1


def test_store_enforces_receipt_identity_independently(store: Store) -> None:
    with store.transaction():
        store.put_receipt("a", "batch", {"accepted": 1}, NOW)
    with pytest.raises((ValueError, sqlite3.IntegrityError)), store.transaction():
        store.put_receipt("a", "batch", {"accepted": 99}, NOW)
    assert store.get_receipt("a", "batch") == {"accepted": 1}


def test_full_first_seen_context_is_retained_without_ua_classification(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    value = batch()
    value["context"] = {
        "referrer": "https://www.example.org/start",
        "utm": {"source": "news", "medium": "mail", "campaign": "launch", "term": "term", "content": "button"},
        "lang": "en",
        "tz": "UTC",
        "screenW": 1440,
        "screenH": 900,
        "dpr": 2,
    }
    engine.ingest(value)
    second = batch(event_id="next", batch_id="next")
    second["context"] = {"referrer": "https://other.example", "lang": "fr", "utm": {"source": "late"}}
    engine.ingest(second)
    session = store.sessions()[0]
    assert session["referrer"] == "https://www.example.org/start"
    assert session["referrer_host"] == "example.org"
    assert [session["utm_" + key] for key in ["source", "medium", "campaign", "term", "content"]] == [
        "news",
        "mail",
        "launch",
        "term",
        "button",
    ]
    assert (session["lang"], session["tz"], session["screen_w"], session["screen_h"]) == ("en", "UTC", 1440, 900)
    assert "device" not in session and "dpr" not in session


def test_identity_bounds_count_code_points_and_never_normalize_unicode(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    identities = ["é" * 128, "e\u0301" * 64, "é" * 64]
    for index, identity in enumerate(identities):
        assert engine.ingest(batch(event_id=identity, batch_id=str(index))).accepted == 1
    assert [row["event_id"] for row in store.iter_events()] == identities
    rejected = engine.ingest(batch(event_id="é" * 129, batch_id="overlong"))
    assert rejected.accepted == 0 and rejected.errors[0]["code"] == "invalid_event_id"


def test_heatmap_weights_round_half_up_without_float_tie_drift(store: Store) -> None:
    sample = {
        "site_key": "a",
        "path": "/map",
        "kind": "pointer",
        "x": 1,
        "y": 1,
        "vw": 100,
        "vh": 100,
        "occurred_at": NOW,
    }
    with store.transaction():
        for _ in range(20000):
            store.append_event(sample)
        for _ in range(3):
            store.append_event({**sample, "x": 50, "y": 50})
    cells = Heuristics(store).heatmap("a", "/map", grid=10)["cells"]
    assert cells == [{"x": 0, "y": 0, "count": 20000, "weight": 1.0}, {"x": 5, "y": 5, "count": 3, "weight": 0.0002}]


def test_invalid_unicode_metadata_is_an_indexed_refusal_on_both_stores(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    value = batch()
    value["events"][0]["props"] = {"bad": "\ud800"}
    result = engine.ingest(value)
    assert result.accepted == 0 and result.errors == ({"index": 0, "code": "invalid_props"},)
    assert list(store.iter_events()) == []
