import hashlib
import hmac
from collections import OrderedDict
from dataclasses import replace

import pytest

from fancy_heuristics import ASGIApp, Config, EnvelopeError, Heuristics, Store
from tests.helpers import DAY, NOW, batch, request


def pixel(ts: object) -> dict[str, object]:
    return {"siteKey": "a", "style": "badge", "mode": "floating", "visible": True, "path": "/", "ts": ts}


def test_legal_repeated_unread_headers_and_user_agent_do_not_drop_a_beacon(store: Store) -> None:
    headers = [
        (b"content-type", b"application/json"),
        (b"cookie", b"a=1"),
        (b"cookie", b"b=2"),
        (b"x-unused", b"one"),
        (b"x-unused", b"two"),
        (b"user-agent", b"first"),
        (b"user-agent", b"second"),
    ]
    assert request(ASGIApp(Heuristics(store, clock=lambda: NOW)), batch(), headers=headers)[0] == 202
    assert next(store.iter_events())["ua"] == "first"


@pytest.mark.parametrize("name", [b"origin", b"content-length", b"content-type", b"access-control-request-headers"])
def test_ambiguous_repeated_headers_are_refused(store: Store, name: bytes) -> None:
    headers = [(b"content-type", b"application/json")] if name != b"content-type" else []
    headers += [(name, b"one"), (name, b"two")]
    assert request(ASGIApp(Heuristics(store, clock=lambda: NOW)), batch(), headers=headers)[0] == 400
    assert list(store.iter_events()) == []


@pytest.mark.parametrize(
    ("timestamp", "status"),
    [(NOW + DAY, 202), (NOW + DAY + 1, 422), (NOW - 30 * DAY, 202), (NOW - 30 * DAY - 1, 422), (1e300, 422)],
)
def test_public_pixel_time_limits_are_inclusive_and_refuse_huge_numbers(
    store: Store, timestamp: object, status: int
) -> None:
    result, _, body = request(ASGIApp(Heuristics(store, clock=lambda: NOW)), pixel(timestamp), path="/heuristics/pixel")
    assert result == status
    if status == 422:
        assert body["fields"] == ["ts"] and store.pings() == []


@pytest.mark.parametrize("timestamp", [1e300, -(1 << 63) - 1, 1 << 63, "9223372036854775808"])
def test_trusted_event_import_still_refuses_unrepresentable_timestamps(store: Store, timestamp: object) -> None:
    value = batch()
    value["events"][0]["ts"] = timestamp
    result = Heuristics(store, clock=lambda: NOW).ingest(value, public=False)
    assert result.accepted == 0 and result.errors == ({"index": 0, "code": "invalid_ts"},)
    assert list(store.iter_events()) == []


@pytest.mark.parametrize("timestamp", [-(1 << 63), (1 << 63) - 1])
def test_trusted_event_timestamp_extremes_remain_exact(store: Store, timestamp: int) -> None:
    value = batch(ts=timestamp)
    assert Heuristics(store, clock=lambda: NOW).ingest(value, public=False).accepted == 1
    assert next(store.iter_events())["occurred_at"] == timestamp


def test_trusted_pixel_import_skips_skew_but_not_signed64_bounds(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    assert engine.ping(pixel(NOW - 500 * DAY))["pinged_at"] == NOW - 500 * DAY
    with pytest.raises(EnvelopeError):
        engine.ping(pixel(1e300))


@pytest.mark.parametrize("path", [None, "absent"])
def test_null_or_absent_event_path_uses_route_path(store: Store, path: object) -> None:
    value = batch()
    value["events"][0]["route"] = {"path": "/fallback?private=1"}
    if path == "absent":
        del value["events"][0]["path"]
    else:
        value["events"][0]["path"] = path
    assert Heuristics(store, clock=lambda: NOW).ingest(value).accepted == 1
    assert next(store.iter_events())["path"] == "/fallback"


def test_empty_path_does_not_use_route_fallback(store: Store) -> None:
    value = batch()
    value["events"][0].update(path="", route={"path": "/fallback"})
    assert Heuristics(store, clock=lambda: NOW).ingest(value).errors[0]["code"] == "invalid_path"


def test_error_callback_failure_cannot_prevent_the_500_response(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    observed = []

    def fail(*args: object) -> None:
        raise RuntimeError("store detail")

    def broken(error: Exception) -> None:
        observed.append(type(error).__name__)
        raise RuntimeError("callback detail")

    monkeypatch.setattr(store, "append_event", fail)
    status, _, body = request(ASGIApp(Heuristics(store, clock=lambda: NOW), on_error=broken), batch())
    assert status == 500 and body == {"error": "internal_error"} and observed == ["RuntimeError"]


def test_new_client_evicts_the_oldest_quota_window_not_the_newest(store: Store) -> None:
    app = ASGIApp(
        Heuristics(store, config=replace(Config(), throttle_requests=1, throttle_max_clients=2), clock=lambda: NOW)
    )
    assert request(app, batch(), client="192.0.2.1")[0] == 202
    assert request(app, batch(), client="192.0.2.2")[0] == 202
    assert request(app, batch(), client="192.0.2.3")[0] == 202
    assert request(app, batch(), client="192.0.2.2")[0] == 429
    assert len(app._clients) == 2
    key = hmac.new(app._client_key, b"192.0.2.1", hashlib.sha256).digest()
    assert key not in app._clients


def test_quota_expiration_work_is_incremental_not_a_full_table_scan(store: Store) -> None:
    class Meter(OrderedDict):
        touched = 0

        def __iter__(self):
            for key in super().__iter__():
                self.touched += 1
                yield key

        def items(self):
            for item in super().items():
                self.touched += 1
                yield item

    app = ASGIApp(Heuristics(store, clock=lambda: NOW))
    meter = Meter()
    for number in range(5000):
        meter[number.to_bytes(4, "big")] = (NOW + 60000, 0)
    app._clients = meter
    assert app._admit("192.0.2.1")
    print(f"quota table entries=5000, entries visited={meter.touched}")
    assert meter.touched <= 2
