"""Framework-free ingestion and query operations over the Store protocol."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import math
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from typing import Any
from urllib.parse import urlsplit

from .config import Config
from .paths import PathRedactor
from .stores import Row, Store

CORE_NAMES = (
    "ui.view",
    "ui.activate",
    "ui.change",
    "ui.submit",
    "ui.open",
    "ui.close",
    "ui.copy",
    "engage.time",
    "engage.scroll",
    "pointer.sample",
    "agent.act",
    "agent.tool",
    "error.js",
    "error.promise",
    "error.http",
    "error.component",
    "perf.vitals",
    "friction.rage",
    "friction.dead",
    "friction.error-click",
    "feature.used",
    "feature.denied",
    "feature.limit",
)
LEGACY_NAMES = {
    "pageview": "ui.view",
    "click": "ui.activate",
    "dwell": "engage.time",
    "scroll": "engage.scroll",
    "pointer": "pointer.sample",
}
KINDS = {name: kind for kind, name in LEGACY_NAMES.items()}
NAME = re.compile(r"[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+\Z")
HANDLE = re.compile(r"[A-Za-z0-9_.:-]+\Z")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z", re.IGNORECASE)
HEX = re.compile(r"[0-9a-f]+\Z", re.IGNORECASE)
INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1
NUMERIC_TIME = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?\Z")


class EnvelopeError(ValueError):
    def __init__(self, fields: Sequence[str]) -> None:
        self.fields = tuple(fields)
        super().__init__("Invalid request envelope")


class EventRejected(ValueError):
    """A closed diagnostic code, never user data in a public error message."""


@dataclass(frozen=True)
class IngestResult:
    accepted: int
    errors: tuple[Row, ...] = ()
    replayed: bool = False

    @property
    def rejected(self) -> int:
        return len(self.errors)

    def to_response(self) -> Row:
        return {
            "ok": True,
            "replayed": self.replayed,
            "accepted": self.accepted,
            "rejected": self.rejected,
            "errors": copy.deepcopy(list(self.errors)),
        }


def _text(value: object, maximum: int) -> str | None:
    if value is None or isinstance(value, (dict, list, tuple)):
        return None
    if isinstance(value, bool):
        value = "1" if value else ""
    result = " ".join(str(value).split())
    return result[:maximum] if result and _valid_utf8(result) else None


def _valid_utf8(value: str) -> bool:
    try:
        value.encode("utf-8")
        return True
    except UnicodeError:
        return False


def _number(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise EventRejected("invalid_number")
    try:
        result = float(value)
    except (ValueError, OverflowError) as error:
        raise EventRejected("invalid_number") from error
    if not math.isfinite(result):
        raise EventRejected("invalid_number")
    return result


def _handle(value: object, maximum: int) -> str | None:
    return value[:maximum] if isinstance(value, str) and value and _valid_utf8(value) else None


def _weight(count: int, maximum: int) -> float:
    # PHP's positive half-up round(count/max,4), with no binary tie drift.
    return ((count * 10000 * 2 + maximum) // (maximum * 2)) / 10000


def _json_scalar(value: object) -> str:
    """Compact ASCII/slash-escaped scalar JSON for the PHP metadata byte bound."""
    if isinstance(value, float):
        if not math.isfinite(value):
            raise EventRejected("invalid_meta")
        text = repr(value)
        if value == 0:
            return "-0" if math.copysign(1, value) < 0 else "0"
        if 0.0001 <= abs(value) < 1e17:
            text = format(Decimal(text), "f")
            return text[:-2] if text.endswith(".0") else text
        mantissa, exponent = text.lower().split("e")
        if "." not in mantissa:
            mantissa += ".0"
        exp = int(exponent)
        return f"{mantissa}e{'+' if exp >= 0 else ''}{exp}"
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":")).replace("/", "\\/")


def _signed_timestamp(value: int) -> int:
    if not INT64_MIN <= value <= INT64_MAX:
        raise EventRejected("invalid_ts")
    return value


def _timestamp(value: object, now: int) -> int:
    if value is None:
        return _signed_timestamp(now)
    if isinstance(value, bool):
        raise EventRejected("invalid_ts")
    try:
        if isinstance(value, int):
            return _signed_timestamp(value)
        if isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError
            return _signed_timestamp(int(value))
        if isinstance(value, str) and NUMERIC_TIME.fullmatch(value):
            numeric = Decimal(value)
            if numeric <= INT64_MIN - 1 or numeric >= INT64_MAX + 1:
                raise ValueError
            return _signed_timestamp(int(numeric))
        if isinstance(value, str):
            date = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if date.tzinfo is None:
                date = date.replace(tzinfo=UTC)
            return _signed_timestamp(int(date.timestamp() * 1000))
    except (ValueError, OverflowError, OSError, InvalidOperation) as error:
        raise EventRejected("invalid_ts") from error
    raise EventRejected("invalid_ts")


def cors_headers(origin: str | None, config: Config, existing_vary: Sequence[str] = ()) -> Row:
    grant = bool(
        config.cors_enabled
        and origin not in (None, "", "*")
        and ("*" in config.allowed_origins or origin in config.allowed_origins)
    )
    return {
        "allow_origin": [origin] if grant else [],
        "allow_credentials": "true" if grant else None,
        "allow_methods": "POST, OPTIONS" if grant else None,
        "allow_headers": "Content-Type" if grant else None,
        "max_age": str(config.cors_max_age) if grant else None,
        "vary": sorted(set([*existing_vary, "Origin"])) if config.cors_enabled else sorted(set(existing_vary)),
    }


class Heuristics:
    def __init__(self, store: Store, *, config: Config | None = None, clock: Callable[[], int] | None = None) -> None:
        self.store = store
        self.config = config or Config()
        self._redactor = PathRedactor(self.config.secret_words, self.config.redact)
        self.clock = clock or (lambda: time.time_ns() // 1000000)

    def _envelope(self, payload: Row) -> None:
        limit = self.config.limits
        bad = []
        if (
            not isinstance(payload.get("siteKey"), str)
            or not 0 < len(payload["siteKey"]) <= limit.max_key_length
            or not _valid_utf8(payload["siteKey"])
        ):
            bad.append("siteKey")
        for key in ("sessionId", "batchId"):
            value = payload.get(key)
            if value is not None and (
                not isinstance(value, str) or len(value) > limit.max_key_length or not _valid_utf8(value)
            ):
                bad.append(key)
        version = payload.get("schemaVersion")
        if version is not None and (type(version) is not int or version not in (1, 2)):
            bad.append("schemaVersion")
        events = payload.get("events")
        if not isinstance(events, list) or not 0 < len(events) <= limit.max_events_per_batch:
            bad.append("events")
        if payload.get("context") is not None and not isinstance(payload["context"], dict):
            bad.append("context")
        if bad:
            raise EnvelopeError(bad)

    def _path(self, raw: object) -> str:
        if not isinstance(raw, str):
            raise EventRejected("invalid_path")
        value = re.split(r"[?#]", raw, maxsplit=1)[0]
        if not value or len(value) > self.config.limits.max_path_length or not _valid_utf8(value):
            raise EventRejected("invalid_path")
        return value

    def _map(self, value: object, code: str) -> Row | None:
        if value is None:
            return None
        limits = self.config.limits
        if not isinstance(value, dict) or len(value) > limits.max_meta_keys:
            raise EventRejected(code)
        for key, item in value.items():
            if not isinstance(key, str) or len(key) > limits.max_meta_key_length:
                raise EventRejected(code)
            if item is not None and not isinstance(item, (str, int, float, bool)):
                raise EventRejected(code)
            if isinstance(item, float) and not math.isfinite(item):
                raise EventRejected(code)
            if not _valid_utf8(key) or (isinstance(item, str) and not _valid_utf8(item)):
                raise EventRejected(code)
        try:
            encoded = "{" + ",".join(_json_scalar(key) + ":" + _json_scalar(item) for key, item in value.items()) + "}"
            if len(encoded.encode("ascii")) > limits.max_meta_bytes:
                raise EventRejected(code)
        except (UnicodeError, ValueError, TypeError) as error:
            raise EventRejected(code) from error
        return copy.deepcopy(value)

    def _normalize(self, raw: object, batch: Row, now: int, public: bool, user_agent: str | None) -> Row:
        if not isinstance(raw, dict):
            raise EventRejected("invalid_event")
        limits = self.config.limits
        v2 = "name" in raw or batch.get("schemaVersion") == 2
        legacy_kind = raw.get("kind")
        name = raw.get("name") if v2 else LEGACY_NAMES.get(legacy_kind) if isinstance(legacy_kind, str) else None
        if v2:
            if not isinstance(name, str) or len(name) > limits.max_name_length or not NAME.fullmatch(name):
                raise EventRejected("invalid_name")
            if name not in (*CORE_NAMES, *self.config.names):
                raise EventRejected("unknown_name")
        elif name is None:
            raise EventRejected("invalid_kind")
        assert isinstance(name, str)
        identity = raw.get("eventId") if v2 else None
        if identity == "":
            identity = None
        if identity is not None:
            if not isinstance(identity, str) or len(identity) > limits.max_key_length:
                raise EventRejected("invalid_event_id")
            try:
                identity.encode("utf-8")
            except UnicodeError as error:
                raise EventRejected("invalid_event_id") from error
        route_value = raw.get("route")
        route: Row = route_value if isinstance(route_value, dict) else {}
        raw_path = raw.get("path")
        path = self._path(route.get("path") if raw_path is None else raw_path)
        timestamp = _timestamp(raw.get("ts"), now)
        if public and (
            timestamp > now + limits.max_future_skew_seconds * 1000
            or timestamp < now - limits.max_past_skew_seconds * 1000
        ):
            raise EventRejected("invalid_ts")
        actor = raw.get("actor", "human")
        if actor not in ("human", "agent"):
            actor = "human"
        kind = KINDS.get(name, name.split(".", 1)[0]) if v2 else raw["kind"]
        meta = None if v2 else self._map(raw.get("meta"), "invalid_meta")
        props = self._map(raw.get("props"), "invalid_props") if v2 else None
        label = _text(raw.get("label"), limits.max_label_length) if not v2 else None
        if not v2 and kind == "click" and actor == "agent":
            kind = "agent"
            is_tool = meta is not None and meta.get("via") == "relay"
            name = "agent.tool" if is_tool else "agent.act"
            action = _text(meta.get("action"), limits.max_name_length) if meta else None
            if action is not None:
                props = {"tool" if is_tool else "action": action}
        if not v2 and label is not None:
            props = {**(props or {}), "legacy_label": label}
        target: Row = {"component": None, "part": None, "instance": None, "role": None, "target_name": None}
        if v2 and raw.get("target") is not None:
            supplied = raw["target"]
            if not isinstance(supplied, dict):
                raise EventRejected("invalid_target")
            for key in ("component", "part", "role"):
                value = supplied.get(key, "none" if key == "component" else None)
                if value is not None and (
                    not isinstance(value, str)
                    or not HANDLE.fullmatch(value)
                    or len(value) > limits.max_target_handle_length
                ):
                    raise EventRejected("invalid_target")
                target[key] = value
            if isinstance(supplied.get("instance"), (list, dict)):
                raise EventRejected("invalid_target")
            target["instance"] = _text(supplied.get("instance"), limits.max_target_instance_length)
            target["role"] = _text(target["role"], limits.max_target_role_length)
            target["target_name"] = _text(supplied.get("name"), limits.max_target_name_length)
        numbers = {
            key: _number(raw.get(wire, raw.get(key)))
            for key, wire in [
                ("x", "x"),
                ("y", "y"),
                ("vw", "vw"),
                ("vh", "vh"),
                ("scroll_pct", "scrollPct"),
                ("dwell_ms", "dwellMs"),
            ]
        }
        for key, value in numbers.items():
            if value is None:
                continue
            if key in ("x", "y") and abs(value) > limits.max_coordinate:
                raise EventRejected("invalid_number")
            if key in ("vw", "vh") and not 0 <= value <= limits.max_coordinate:
                raise EventRejected("invalid_number")
            if key == "scroll_pct" and not 0 <= value <= limits.max_scroll_pct:
                raise EventRejected("invalid_number")
            if key == "dwell_ms" and not 0 <= value <= limits.max_dwell_ms:
                raise EventRejected("invalid_number")
            if key != "scroll_pct":
                numbers[key] = int(value)
        pattern = "/".join(
            ":id"
            if (segment.isascii() and segment.isdecimal())
            or UUID.fullmatch(segment)
            or (len(segment) >= limits.min_hex_id_length and HEX.fullmatch(segment))
            else segment
            for segment in path.split("/")
        )
        supplied_pattern = route.get("pattern") if v2 else None
        # Judge complete input before clipping; derive :id from the raw path.
        if isinstance(supplied_pattern, str):
            supplied_pattern = self._redactor.path(supplied_pattern)
        route_pattern = _handle(supplied_pattern, limits.max_route_pattern_length)
        route_pattern = route_pattern or self._redactor.path(pattern)[: limits.max_route_pattern_length]
        return {
            "site_key": batch["siteKey"],
            "session_id": batch.get("sessionId"),
            "actor": actor,
            "kind": kind,
            "name": name,
            "schema_version": 2 if v2 else 1,
            "event_id": identity,
            "path": self._redactor.path(path),
            "occurred_at": timestamp,
            "route_name": _handle(route.get("name"), limits.max_route_name_length) if v2 else None,
            "route_pattern": route_pattern,
            "title": _text(raw.get("title"), limits.max_title_length) if v2 and name == "ui.view" else None,
            **target,
            "target_id": _text(raw.get("targetId"), limits.max_target_id_length) if not v2 else None,
            "label": label,
            "props": props,
            "meta": meta,
            **numbers,
            "ua": user_agent[: limits.max_user_agent_length] if user_agent else None,
        }

    def ingest(self, payload: Mapping[str, Any], *, user_agent: str | None = None, public: bool = True) -> IngestResult:
        value = dict(payload)
        self._envelope(value)
        now = self.clock()
        with self.store.transaction():
            batch_id = value.get("batchId")
            if batch_id is not None:
                receipt = self.store.get_receipt(value["siteKey"], batch_id)
                if receipt is not None:
                    return IngestResult(receipt["accepted"], tuple(copy.deepcopy(receipt["errors"])), replayed=True)
            saved = []
            errors = []
            for index, raw in enumerate(value["events"]):
                try:
                    event = self._normalize(raw, value, now, public, user_agent)
                    if event["event_id"] is not None and self.store.has_event(event["site_key"], event["event_id"]):
                        raise EventRejected("duplicate")
                except EventRejected as error:
                    errors.append({"index": index, "code": str(error)})
                    continue
                saved.append(self.store.append_event(event))
            self._rollup(value, saved)
            result = IngestResult(len(saved), tuple(errors))
            if batch_id is not None:
                self.store.put_receipt(value["siteKey"], batch_id, result.to_response(), now)
            return result

    def _rollup(self, batch: Row, events: list[Row]) -> None:
        site, identifier = batch["siteKey"], batch.get("sessionId")
        if not identifier or not events:
            return
        ordered = sorted(events, key=lambda event: event["occurred_at"])
        first, last = ordered[0], ordered[-1]
        session = self.store.get_session(site, identifier)
        if session is None:
            context = batch.get("context") or {}
            utm_value = context.get("utm")
            utm: Row = utm_value if isinstance(utm_value, dict) else {}
            maximum = self.config.limits.max_context_value_length
            raw_referrer = context.get("referrer")
            if isinstance(raw_referrer, str):
                raw_referrer = self._redactor.url(raw_referrer)
            referrer = _handle(raw_referrer, maximum)
            try:
                host = urlsplit(referrer).hostname if referrer else None
            except ValueError:
                host = None
            if host and host.lower().startswith("www."):
                host = host[4:]
            dimensions = {}
            for field, wire in [("screen_w", "screenW"), ("screen_h", "screenH")]:
                try:
                    dimension = _number(context.get(wire))
                except EventRejected:
                    dimension = None
                dimensions[field] = (
                    int(dimension)
                    if dimension is not None and 0 <= dimension <= self.config.limits.max_coordinate
                    else None
                )
            session = {
                "site_key": site,
                "session_id": identifier,
                "actor": first["actor"],
                "started_at": first["occurred_at"],
                "last_event_at": first["occurred_at"],
                "landing_path": first["path"],
                "exit_path": first["path"],
                "events": 0,
                "pageviews": 0,
                "lang": _handle(context.get("lang"), maximum),
                "tz": _handle(context.get("tz"), maximum),
                "referrer": referrer,
                "referrer_host": host,
                **{
                    "utm_" + key: _handle(utm.get(key), maximum)
                    for key in ("source", "medium", "campaign", "term", "content")
                },
                **dimensions,
            }
        if first["occurred_at"] < session["started_at"]:
            session["started_at"], session["landing_path"] = first["occurred_at"], first["path"]
        if last["occurred_at"] >= session["last_event_at"]:
            session["last_event_at"], session["exit_path"], session["actor"] = (
                last["occurred_at"],
                last["path"],
                last["actor"],
            )
        session["events"] += len(events)
        session["pageviews"] += sum(event["kind"] == "pageview" for event in events)
        session["duration_ms"] = max(0, session["last_event_at"] - session["started_at"])
        session["is_bounce"] = session["pageviews"] <= 1 and session["events"] - session["pageviews"] <= 1
        self.store.put_session(session)

    def heatmap(self, site: str, path: str, grid: int | None = None, time_range: Sequence[int] | None = None) -> Row:
        grid = max(1, self.config.grid_size if grid is None else grid)
        buckets: dict[tuple[int, int], int] = {}
        total = 0
        for event in self.store.iter_events(site, path):
            if event["kind"] not in ("pointer", "click") or event.get("x") is None or event.get("y") is None:
                continue
            if not event.get("vw") or not event.get("vh") or event["vw"] <= 0 or event["vh"] <= 0:
                continue
            if time_range is not None and not time_range[0] <= event["occurred_at"] <= time_range[1]:
                continue
            x = math.floor(min(max(event["x"] / event["vw"], 0), 0.999999) * grid)
            y = math.floor(min(max(event["y"] / event["vh"], 0), 0.999999) * grid)
            buckets[(x, y)] = buckets.get((x, y), 0) + 1
            total += 1
        maximum = max(buckets.values(), default=0)
        return {
            "site_key": site,
            "path": path,
            "grid_size": grid,
            "sample_count": total,
            "max": maximum,
            "cells": [
                {"x": x, "y": y, "count": count, "weight": _weight(count, maximum)}
                for (x, y), count in sorted(buckets.items(), key=lambda item: (item[0][1], item[0][0]))
            ],
        }

    def ping(
        self, payload: Mapping[str, Any], *, ip: str | None = None, user_agent: str | None = None, public: bool = False
    ) -> Row:
        limits = self.config.limits
        bad = []
        for key in ("siteKey", "style", "mode", "path"):
            if not isinstance(payload.get(key), str) or not payload[key] or not _valid_utf8(payload[key]):
                bad.append(key)
        if type(payload.get("visible")) is not bool:
            bad.append("visible")
        if isinstance(payload.get("siteKey"), str) and len(payload["siteKey"]) > limits.max_key_length:
            bad.append("siteKey")
        for field, maximum in [("style", limits.max_pixel_style_length), ("mode", limits.max_pixel_mode_length)]:
            if isinstance(payload.get(field), str) and len(payload[field]) > maximum:
                bad.append(field)
        if bad:
            raise EnvelopeError(bad)
        # Approved privacy contract: a query-only pixel path becomes root.
        path = re.split(r"[?#]", payload["path"], maxsplit=1)[0] or "/"
        if len(path) > limits.max_path_length:
            raise EnvelopeError(["path"])
        try:
            now = self.clock()
            if public and payload.get("ts") is not None:
                _number(payload["ts"])
            at = _timestamp(payload.get("ts"), now)
            if public and (
                at > now + limits.max_future_skew_seconds * 1000 or at < now - limits.max_past_skew_seconds * 1000
            ):
                raise EventRejected("invalid_ts")
        except EventRejected as error:
            raise EnvelopeError(["ts"]) from error
        hash_key = self.config.ip_hash_key
        hashed = hmac.new(hash_key, ip.encode("utf-8"), hashlib.sha256).hexdigest() if hash_key and ip else None
        row = {
            "site_key": payload["siteKey"],
            "style": payload["style"],
            "mode": payload["mode"],
            "visible": payload["visible"],
            "path": self._redactor.path(path),
            "pinged_at": at,
            "ip_hash": hashed,
            "ua": user_agent[: limits.max_user_agent_length] if user_agent else None,
        }
        with self.store.transaction():
            return self.store.append_ping(row)

    def prune(self, *, dry_run: bool = False) -> dict[str, int]:
        now = self.clock()
        retention = self.config.retention
        cutoffs = {
            "events": now - retention.events_days * 86400000,
            "pointer": now - retention.pointer_days * 86400000,
            "pings": now - retention.pings_days * 86400000,
            "sessions": now - retention.sessions_days * 86400000,
            "receipts": now - retention.receipts_days * 86400000,
        }
        return self.store.prune(cutoffs, dry_run=dry_run)
