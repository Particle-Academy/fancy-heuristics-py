import asyncio
import json
from typing import Any

from fancy_heuristics import ASGIApp

NOW = 1717000000000
DAY = 86400000


def batch(*, event_id: str = "event-a", batch_id: str = "batch-a", ts: int = NOW) -> dict[str, Any]:
    return {
        "schemaVersion": 2,
        "siteKey": "site-a",
        "sessionId": "session-a",
        "batchId": batch_id,
        "events": [{"eventId": event_id, "name": "ui.view", "path": "/", "ts": ts}],
    }


def request(
    app: ASGIApp,
    body: bytes | dict[str, Any],
    *,
    headers: list[tuple[bytes, bytes]] | None = None,
    method: str = "POST",
    path: str = "/heuristics/collect",
    messages: list[dict[str, Any]] | None = None,
    client: str = "192.0.2.1",
) -> tuple[int, dict[str, str], dict[str, Any]]:
    content = json.dumps(body).encode() if isinstance(body, dict) else body
    queue = list(messages) if messages is not None else [{"type": "http.request", "body": content, "more_body": False}]
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        assert queue, "The app read past the request body"
        return queue.pop(0)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": headers or [(b"content-type", b"application/json")],
        "client": (client, 12345),
    }
    asyncio.run(app(scope, receive, send))
    assert len(sent) == 2
    return (
        sent[0]["status"],
        {k.decode().lower(): v.decode() for k, v in sent[0]["headers"]},
        json.loads(sent[1]["body"]) if sent[1]["body"] else {},
    )
