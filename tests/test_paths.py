"""Shared address contract and storage boundaries, including raw-path route derivation."""

from dataclasses import replace
from typing import Any

import fancy_conformance as shared
import pytest

import fancy_heuristics as api
from fancy_heuristics import Config, EnvelopeError, Heuristics, Store

ROWS = shared.cases("heuristics/paths")
assert len(ROWS) == 87, "The complete shared path table is required"


@pytest.mark.parametrize("row", ROWS, ids=[row["id"] for row in ROWS])
def test_shared_address_cases_on_both_stores(store: Store, row: dict[str, Any]) -> None:
    rule = api.PathRedactor()
    method = rule.path if row["input"]["kind"] == "path" else rule.url
    actual = method(row["input"]["value"])
    assert actual == row["expected"]
    assert method(actual) == actual


def batch(path: str, *, pattern: str | None = None, referrer: str | None = None) -> dict[str, Any]:
    event: dict[str, Any] = {"name": "ui.view", "eventId": "view-one", "path": path, "ts": 1717000000000}
    if pattern is not None:
        event["route"] = {"pattern": pattern}
    result: dict[str, Any] = {
        "schemaVersion": 2,
        "siteKey": "made-up-site",
        "sessionId": "one-session",
        "events": [event],
    }
    if referrer is not None:
        result["context"] = {"referrer": referrer}
    return result


def test_all_ingest_and_rollup_addresses_are_redacted(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: 1717000000000)
    payload = batch(
        "/reset-password/RawSecret123456789",
        pattern="/invites/accept/PatternSecret987654321",
        referrer="https://name:password@example.com/reset-password/ReferrerSecret246813579?query=secret#fragment",
    )
    assert engine.ingest(payload).accepted == 1
    event = next(iter(store.iter_events()))
    session = store.sessions()[0]
    assert event["path"] == "/reset-password/:token"
    assert event["route_pattern"] == "/invites/accept/:token"
    assert (session["landing_path"], session["exit_path"]) == (event["path"], event["path"])
    assert session["referrer"] == "https://example.com/reset-password/:token"
    assert session["referrer_host"] == "example.com"
    assert payload["events"][0]["path"] == "/reset-password/RawSecret123456789", "Never mutate caller-owned input"


def test_pattern_is_derived_from_raw_ids_before_redaction(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: 1717000000000)
    assert engine.ingest(batch("/orders/550e8400-e29b-41d4-a716-446655440000")).accepted == 1
    event = next(iter(store.iter_events()))
    assert event["path"] == "/orders/:token"
    assert event["route_pattern"] == "/orders/:id"


@pytest.mark.parametrize("name", api.CORE_NAMES)
def test_every_taxonomy_event_has_safe_addresses(store: Store, name: str) -> None:
    payload = batch("/reset-password/short", pattern="/invites/short")
    payload["events"][0]["name"] = name
    assert Heuristics(store, clock=lambda: 1717000000000).ingest(payload).accepted == 1
    event = next(iter(store.iter_events()))
    assert (event["path"], event["route_pattern"]) == ("/reset-password/:token", "/invites/:token")


@pytest.mark.parametrize("kind", ["pageview", "click", "dwell", "scroll", "pointer"])
def test_legacy_paths_and_derived_patterns_are_safe(store: Store, kind: str) -> None:
    engine = Heuristics(store, clock=lambda: 1717000000000)
    assert (
        engine.ingest({"siteKey": "made-up-site", "events": [{"kind": kind, "path": "/reset-password/short"}]}).accepted
        == 1
    )
    event = next(iter(store.iter_events()))
    assert event["path"] == event["route_pattern"] == "/reset-password/:token"


def test_explicit_pattern_is_redacted_before_clipping(store: Store) -> None:
    config = replace(Config(), limits=replace(Config().limits, max_route_pattern_length=8))
    engine = Heuristics(store, config=config, clock=lambda: 1717000000000)
    assert engine.ingest(batch("/safe", pattern="/RawSecret123456789")).accepted == 1
    assert next(iter(store.iter_events()))["route_pattern"] == "/:token"


def test_late_arrivals_update_safe_landing_and_exit_without_rewriting_history(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: 1717000000000)
    for index, (path, at) in enumerate(
        [
            ("/reset-password/first", 1717000000000),
            ("/invites/newest", 1717000000002),
            ("/verify/earliest", 1716999999999),
        ]
    ):
        payload = batch(path)
        payload["events"][0].update(eventId=str(index), ts=at)
        assert engine.ingest(payload).accepted == 1
        session = store.sessions()[0]
        assert session["exit_path"] == ("/reset-password/:token" if index == 0 else "/invites/:token")
        assert session["landing_path"] == ("/verify/:token" if index == 2 else "/reset-password/:token")
    assert [event["path"] for event in store.iter_events()] == [
        "/reset-password/:token",
        "/invites/:token",
        "/verify/:token",
    ]


def test_public_helpers_and_disabled_redactor() -> None:
    assert api.redact_path("/reset-password/short") == "/reset-password/:token"
    assert (
        api.redact_url("https://example.com/reset-password/short?secret") == "https://example.com/reset-password/:token"
    )
    rule = api.PathRedactor(enabled=False)
    assert rule.path("/reset-password/short") == "/reset-password/short"
    assert (
        rule.url("https://example.com/reset-password/short?secret") == "https://example.com/reset-password/short?secret"
    )


def test_pixel_ingest_redacts_after_stripping_query_and_fragment(store: Store) -> None:
    row = Heuristics(store).ping(
        {
            "siteKey": "made-up-site",
            "style": "badge",
            "mode": "placed",
            "visible": True,
            "path": "/%72eset-password/RawSecret123456789?query=secret#fragment",
        }
    )
    assert row["path"] == "/%72eset-password/:token"
    assert store.pings()[0]["path"] == row["path"]


def test_opt_out_is_explicit_and_preserves_its_raw_values(store: Store) -> None:
    engine = Heuristics(store, config=Config(redact=False), clock=lambda: 1717000000000)
    path = "/reset-password/RawSecret123456789"
    referrer = "https://example.com/reset-password/RawSecret123456789?query=secret#fragment"
    assert engine.ingest(batch(path, pattern=path, referrer=referrer)).accepted == 1
    event = next(iter(store.iter_events()))
    assert (event["path"], event["route_pattern"]) == (path, path)
    assert store.sessions()[0]["referrer"] == referrer


def test_custom_words_replace_the_default_words(store: Store) -> None:
    engine = Heuristics(store, config=Config(secret_words=("coupon",)), clock=lambda: 1717000000000)
    assert engine.ingest(batch("/coupon/short", pattern="/reset-password/short")).accepted == 1
    event = next(iter(store.iter_events()))
    assert event["path"] == "/coupon/:token"
    assert event["route_pattern"] == "/reset-password/short"


def test_short_limits_do_not_turn_raw_secrets_into_innocent_prefixes(store: Store) -> None:
    config = replace(Config(), limits=replace(Config().limits, max_context_value_length=26))
    engine = Heuristics(store, config=config, clock=lambda: 1717000000000)
    assert engine.ingest(batch("/safe", referrer="https://example.com/RawSecret123456789")).accepted == 1
    assert store.sessions()[0]["referrer"] == "https://example.com/:token"


def test_redaction_never_relaxes_raw_path_limits(store: Store) -> None:
    config = replace(Config(), limits=replace(Config().limits, max_path_length=12))
    engine = Heuristics(store, config=config, clock=lambda: 1717000000000)
    result = engine.ingest(batch("/reset-password/RawSecret123456789"))
    assert result.accepted == 0
    assert result.errors[0]["code"] == "invalid_path"
    with pytest.raises(EnvelopeError):
        engine.ping(
            {
                "siteKey": "made-up-site",
                "style": "badge",
                "mode": "placed",
                "visible": True,
                "path": "/reset-password/RawSecret123456789",
            }
        )


@pytest.mark.parametrize("options", [{"redact": "false"}, {"secret_words": "reset"}, {"secret_words": (None,)}])
def test_invalid_privacy_config_is_refused(options: dict[str, Any]) -> None:
    with pytest.raises((TypeError, ValueError)):
        Config(**options)
