import asyncio
import hashlib
import hmac
import json
from dataclasses import replace

import pytest

from fancy_heuristics import ASGIApp, Config, Heuristics, Store
from tests.helpers import NOW, batch, request


@pytest.mark.parametrize("body", [b"{", b"\xff", b'{"x":NaN}', b'{"siteKey":"a","siteKey":"b"}', b"[]"])
def test_malformed_body_refuses_before_any_write(store: Store, body: bytes) -> None:
    status, _, _ = request(ASGIApp(Heuristics(store, clock=lambda: NOW)), body)
    assert status in [400, 422]
    assert list(store.iter_events()) == [] and store.sessions() == []


@pytest.mark.parametrize("declared", [False, True])
def test_body_limit_counts_chunks_not_only_content_length(store: Store, declared: bool) -> None:
    config = replace(Config(), max_body_bytes=8)
    app = ASGIApp(Heuristics(store, config=config, clock=lambda: NOW))
    headers = [(b"content-type", b"application/json")]
    if declared:
        headers.append((b"content-length", b"9"))
    messages = [
        {"type": "http.request", "body": b"12345", "more_body": True},
        {"type": "http.request", "body": b"6789", "more_body": False},
    ]
    status, _, _ = request(app, b"", headers=headers, messages=messages)
    assert status == 413
    assert list(store.iter_events()) == []


def test_json_depth_disconnect_and_invalid_length(store: Store) -> None:
    app = ASGIApp(Heuristics(store, config=replace(Config(), max_json_depth=3), clock=lambda: NOW))
    assert request(app, b'{"a":{"b":{"c":{}}}}')[0] == 400
    assert request(app, b"", messages=[{"type": "http.disconnect"}])[0] == 400
    assert (
        request(app, b"{}", headers=[(b"content-type", b"application/json"), (b"content-length", b"wrong")])[0] == 400
    )


def test_cors_on_success_envelope_and_throttle_errors(store: Store) -> None:
    config = replace(Config(), throttle_requests=2)
    app = ASGIApp(Heuristics(store, config=config, clock=lambda: NOW))
    headers = [(b"content-type", b"application/json"), (b"origin", b"https://client.example")]
    assert request(app, b"", method="OPTIONS", headers=headers)[0] == 204
    statuses = [
        request(app, batch(), headers=headers),
        request(app, {}, headers=headers),
        request(app, batch(), headers=headers),
    ]
    assert [r[0] for r in statuses] == [202, 422, 429]
    for _, response_headers, _ in statuses:
        assert response_headers["access-control-allow-origin"] == "https://client.example"
        assert response_headers["access-control-allow-credentials"] == "true"
        assert response_headers["vary"] == "Origin"
    assert len(list(store.iter_events())) == 1


def test_pixel_ip_comes_from_scope_not_forwarded_header(store: Store) -> None:
    app = ASGIApp(Heuristics(store, config=replace(Config(), ip_hash_key=b"key"), clock=lambda: NOW))
    value = {"siteKey": "a", "style": "badge", "mode": "floating", "visible": True, "path": "/"}
    status, _, body = request(
        app,
        value,
        path="/heuristics/pixel",
        headers=[(b"content-type", b"application/json"), (b"x-forwarded-for", b"secret-spoof")],
    )
    assert status == 202 and body["ok"] is True
    assert "secret-spoof" not in str(store.pings())
    assert store.pings()[0]["ip_hash"] == hmac.new(b"key", b"192.0.2.1", hashlib.sha256).hexdigest()


def test_methods_paths_and_content_type(store: Store) -> None:
    app = ASGIApp(Heuristics(store, clock=lambda: NOW))
    assert request(app, {}, path="/other")[0] == 404
    assert request(app, {}, method="GET")[0] == 405
    assert request(app, {}, headers=[(b"content-type", b"text/plain")])[0] == 415


def test_internal_write_error_is_not_success_and_is_not_exposed(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    app = ASGIApp(Heuristics(store, clock=lambda: NOW))

    def fail(*args: object) -> None:
        raise RuntimeError("private database detail")

    monkeypatch.setattr(store, "append_event", fail)
    status, _, body = request(app, batch())
    assert status == 500 and "private database detail" not in str(body)
    assert list(store.iter_events()) == [] and store.sessions() == []


def test_duplicate_keys_in_an_otherwise_valid_body_are_malformed(store: Store) -> None:
    raw = json.dumps(batch(), separators=(",", ":")).replace(
        '"siteKey":"site-a"', '"siteKey":"site-a","siteKey":"other"'
    )
    status, _, _ = request(ASGIApp(Heuristics(store, clock=lambda: NOW)), raw.encode())
    assert status == 400
    assert list(store.iter_events()) == []


@pytest.mark.parametrize("raw", [b'{"extra":1e999}', b'{"extra":"\\ud800"}', b'{"extra":Infinity}'])
def test_nonfinite_and_lone_surrogate_json_is_malformed(store: Store, raw: bytes) -> None:
    assert request(ASGIApp(Heuristics(store, clock=lambda: NOW)), raw)[0] == 400


def test_body_chunk_count_limit_and_length_mismatch(store: Store) -> None:
    app = ASGIApp(Heuristics(store, config=replace(Config(), max_body_chunks=1), clock=lambda: NOW))
    messages = [
        {"type": "http.request", "body": b"", "more_body": True},
        {"type": "http.request", "body": b"{}", "more_body": False},
    ]
    assert request(app, b"", messages=messages)[0] == 413
    headers = [(b"content-type", b"application/json"), (b"content-length", b"1")]
    assert request(app, b"{}", headers=headers)[0] == 400


def test_total_body_deadline_returns_408(store: Store) -> None:
    app = ASGIApp(Heuristics(store, config=replace(Config(), body_timeout_seconds=0.01), clock=lambda: NOW))
    responses: list[dict[str, object]] = []

    async def receive() -> dict[str, object]:
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    async def send(message: dict[str, object]) -> None:
        responses.append(message)

    async def run() -> None:
        await asyncio.wait_for(
            app(
                {
                    "type": "http",
                    "method": "POST",
                    "path": "/heuristics/collect",
                    "headers": [(b"content-type", b"application/json")],
                },
                receive,
                send,
            ),
            timeout=5,
        )

    asyncio.run(run())
    assert responses[0]["status"] == 408


def test_origin_header_cannot_inject_response_headers(store: Store) -> None:
    headers = [(b"content-type", b"application/json"), (b"origin", b"https://good.example\r\nX-Test: injected")]
    status, response_headers, _ = request(ASGIApp(Heuristics(store, clock=lambda: NOW)), batch(), headers=headers)
    assert status == 400
    assert "access-control-allow-origin" not in response_headers


def test_declared_oversize_never_reads_body(store: Store) -> None:
    app = ASGIApp(Heuristics(store, config=replace(Config(), max_body_bytes=8), clock=lambda: NOW))
    headers = [(b"content-type", b"application/json"), (b"content-length", b"9")]
    assert request(app, b"", headers=headers, messages=[])[0] == 413


def test_throttle_capacity_expiry_and_private_client_keys(store: Store) -> None:
    now = [NOW]
    config = replace(Config(), throttle_max_clients=1)
    app = ASGIApp(Heuristics(store, config=config, clock=lambda: now[0]))
    assert request(app, batch(), client="192.0.2.1")[0] == 202
    assert request(app, batch(), client="192.0.2.2")[0] == 202
    assert len(app._clients) == 1
    assert "192.0.2" not in repr(app._clients)
    now[0] += 61000
    assert request(app, batch(), client="192.0.2.2")[0] == 202
