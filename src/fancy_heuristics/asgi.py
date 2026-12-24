"""Plain ASGI HTTP adapter with bounded JSON input and preflight before throttle."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import threading
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from .core import EnvelopeError, Heuristics, cors_headers

Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]


class _BodyError(ValueError):
    def __init__(self, status: int, code: str) -> None:
        self.status = status
        self.code = code
        super().__init__(code)


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _constant(value: str) -> None:
    raise ValueError("nonfinite JSON number")


def _json_depth(raw: bytes | bytearray, maximum: int) -> None:
    depth, quoted, escaped = 0, False, False
    for byte in raw:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (91, 123):
            depth += 1
            if depth > maximum:
                raise ValueError("JSON depth limit")
        elif byte in (93, 125):
            depth -= 1


class ASGIApp:
    def __init__(self, heuristics: Heuristics, *, on_error: Callable[[Exception], None] | None = None) -> None:
        self.heuristics = heuristics
        self.on_error = on_error
        self._clients: OrderedDict[bytes, tuple[int, int]] = OrderedDict()
        self._lock = threading.Lock()
        self._client_key = secrets.token_bytes(32)

    def _admit(self, client: str) -> bool:
        config = self.heuristics.config
        if config.throttle_requests == 0:
            return True
        now = self.heuristics.clock()
        period = int(config.throttle_period_seconds * 1000)
        key = hmac.new(self._client_key, client.encode("utf-8"), hashlib.sha256).digest()
        with self._lock:
            while self._clients:
                oldest = next(iter(self._clients))
                if now < self._clients[oldest][0]:
                    break
                self._clients.popitem(last=False)
            if key in self._clients and now >= self._clients[key][0]:
                del self._clients[key]
            if key not in self._clients:
                if len(self._clients) >= config.throttle_max_clients:
                    self._clients.popitem(last=False)
                self._clients[key] = (now + period, 0)
            end, count = self._clients[key]
            if count >= config.throttle_requests:
                return False
            self._clients[key] = (end, count + 1)
            return True

    async def _body(self, receive: Receive, content_length: str | None) -> dict[str, Any]:
        config = self.heuristics.config
        length = None
        if content_length is not None:
            if not content_length.isascii() or not content_length.isdecimal():
                raise _BodyError(400, "invalid_content_length")
            # Compare decimal text before int(), so arbitrarily long headers are bounded.
            digits = content_length.lstrip("0") or "0"
            bound = str(config.max_body_bytes)
            if len(digits) > len(bound) or (len(digits) == len(bound) and digits > bound):
                raise _BodyError(413, "body_too_large")
            length = int(digits)
        body = bytearray()
        chunks = 0
        async with asyncio.timeout(config.body_timeout_seconds):
            while True:
                message = await receive()
                chunks += 1
                if chunks > config.max_body_chunks:
                    raise _BodyError(413, "body_chunk_limit")
                if message.get("type") != "http.request" or not isinstance(message.get("body", b""), bytes):
                    raise _BodyError(400, "incomplete_body")
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > config.max_body_bytes:
                    raise _BodyError(413, "body_too_large")
                body.extend(chunk)
                if not message.get("more_body", False):
                    break
        if length is not None and length != len(body):
            raise _BodyError(400, "content_length_mismatch")
        try:
            _json_depth(body, config.max_json_depth)
            text = body.decode("utf-8")
            # Reject escaped lone surrogates too: memory and SQLite must agree.
            value: object = json.loads(text, object_pairs_hook=_object, parse_constant=_constant)
            json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (ValueError, UnicodeError, RecursionError) as error:
            raise _BodyError(400, "invalid_json") from error
        if not isinstance(value, dict):
            raise _BodyError(422, "invalid_envelope")
        return value

    async def _respond(
        self,
        send: Send,
        status: int,
        body: Mapping[str, Any],
        origin: str | None,
        extra: list[tuple[bytes, bytes]] | None = None,
        requested_headers: str | None = None,
    ) -> None:
        headers = [(b"content-type", b"application/json; charset=utf-8")]
        result = cors_headers(origin, self.heuristics.config)
        if result["vary"]:
            headers.append((b"vary", ", ".join(result["vary"]).encode("ascii")))
        for origin_value in result["allow_origin"]:
            headers.append((b"access-control-allow-origin", origin_value.encode("latin-1")))
        for key, field in [
            ("allow_credentials", "allow-credentials"),
            ("allow_methods", "allow-methods"),
            ("allow_headers", "allow-headers"),
            ("max_age", "max-age"),
        ]:
            value = requested_headers if key == "allow_headers" and requested_headers and result[key] else result[key]
            if value is not None:
                headers.append((f"access-control-{field}".encode("ascii"), str(value).encode("latin-1")))
        headers.extend(extra or [])
        raw = (
            b""
            if status == 204
            else json.dumps(body, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode()
        )
        headers.append((b"content-length", str(len(raw)).encode("ascii")))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": raw, "more_body": False})

    async def __call__(self, scope: Mapping[str, Any], receive: Receive, send: Send) -> None:
        if scope.get("type") == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope.get("type") != "http":
            raise ValueError("Only ASGI HTTP and lifespan scopes are supported")
        origin = None
        try:
            headers: dict[str, str] = {}
            ambiguous = {"origin", "content-length", "content-type", "access-control-request-headers"}
            for key, raw in scope.get("headers", []):
                name = key.decode("ascii").lower()
                if name not in ambiguous and name != "user-agent":
                    continue
                value = raw.decode("latin-1")
                if (name in ambiguous and name in headers) or any(c in value for c in "\r\n\x00"):
                    raise _BodyError(400, "invalid_headers")
                headers.setdefault(name, value)
            origin = headers.get("origin")
            config = self.heuristics.config
            paths = [config.prefix + "/collect", config.prefix + "/pixel"]
            if scope.get("path") not in paths:
                await self._respond(send, 404, {"error": "not_found"}, origin)
                return
            method = scope.get("method")
            if method == "OPTIONS" and config.cors_enabled:
                await self._respond(
                    send, 204, {}, origin, requested_headers=headers.get("access-control-request-headers")
                )
                return
            if method != "POST":
                await self._respond(send, 405, {"error": "method_not_allowed"}, origin, [(b"allow", b"POST, OPTIONS")])
                return
            client = scope.get("client")
            ip = str(client[0]) if isinstance(client, (list, tuple)) and client else None
            if not self._admit(ip or "unknown"):
                await self._respond(send, 429, {"error": "rate_limited"}, origin)
                return
            if headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
                raise _BodyError(415, "json_required")
            payload = await self._body(receive, headers.get("content-length"))
            user_agent = headers.get("user-agent")
            if scope["path"].endswith("/collect"):
                result = await asyncio.to_thread(self.heuristics.ingest, payload, user_agent=user_agent)
                response = result.to_response()
            else:
                ping = await asyncio.to_thread(self.heuristics.ping, payload, ip=ip, user_agent=user_agent, public=True)
                response = {"ok": True, "id": ping["id"]}
            await self._respond(send, 202, response, origin)
        except _BodyError as error:
            await self._respond(send, error.status, {"error": error.code}, origin)
        except EnvelopeError as error:
            await self._respond(send, 422, {"error": "invalid_envelope", "fields": list(error.fields)}, origin)
        except TimeoutError:
            await self._respond(send, 408, {"error": "body_timeout"}, origin)
        except Exception as error:
            try:
                if self.on_error is not None:
                    self.on_error(error)
            except Exception:
                pass
            await self._respond(send, 500, {"error": "internal_error"}, origin)
