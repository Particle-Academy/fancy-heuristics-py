"""Two stores under the same transaction contract; SQLite uses no ORM."""

from __future__ import annotations

import copy
import json
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from typing import Any, Protocol, cast, runtime_checkable

Row = dict[str, Any]


@runtime_checkable
class Store(Protocol):
    def transaction(self) -> AbstractContextManager[None]: ...
    def get_receipt(self, site: str, batch_id: str) -> Row | None: ...
    def put_receipt(self, site: str, batch_id: str, result: Row, received_at: int) -> None: ...
    def has_event(self, site: str, event_id: str) -> bool: ...
    def append_event(self, event: Row) -> Row: ...
    def iter_events(self, site: str | None = None, path: str | None = None) -> Iterator[Row]: ...
    def get_session(self, site: str, session_id: str) -> Row | None: ...
    def put_session(self, session: Row) -> None: ...
    def sessions(self) -> list[Row]: ...
    def append_ping(self, ping: Row) -> Row: ...
    def pings(self) -> list[Row]: ...
    def prune(self, cutoffs: dict[str, int], *, dry_run: bool = False) -> dict[str, int]: ...
    def close(self) -> None: ...


class MemoryStore:
    def __init__(self) -> None:
        self._events: list[Row] = []
        self._sessions: dict[tuple[str, str], Row] = {}
        self._receipts: dict[tuple[str, str], tuple[int, Row]] = {}
        self._pings: list[Row] = []
        self._event_ids: set[tuple[str, str]] = set()
        self._sequence = 0
        self._ping_sequence = 0
        self._lock = threading.RLock()
        self._closed = False
        self._undo: list[Callable[[], None]] = []
        self._depth = 0

    def _check(self) -> None:
        if self._closed:
            raise RuntimeError("Store is closed")

    @contextmanager
    def transaction(self) -> Iterator[None]:
        with self._lock:
            self._check()
            start = len(self._undo)
            self._depth += 1
            try:
                yield
            except BaseException:
                while len(self._undo) > start:
                    self._undo.pop()()
                raise
            finally:
                self._depth -= 1
                if self._depth == 0:
                    self._undo.clear()

    def _remember(self, undo: Callable[[], None]) -> None:
        if self._depth:
            self._undo.append(undo)

    def get_receipt(self, site: str, batch_id: str) -> Row | None:
        with self._lock:
            self._check()
            item = self._receipts.get((site, batch_id))
            return copy.deepcopy(item[1]) if item is not None else None

    def put_receipt(self, site: str, batch_id: str, result: Row, received_at: int) -> None:
        with self._lock:
            self._check()
            if (site, batch_id) in self._receipts:
                raise ValueError("Batch identity already exists")
            value = (received_at, copy.deepcopy(result))

            def undo() -> None:
                self._receipts.pop((site, batch_id), None)

            self._remember(undo)
            self._receipts[(site, batch_id)] = value

    def has_event(self, site: str, event_id: str) -> bool:
        with self._lock:
            self._check()
            return (site, event_id) in self._event_ids

    def append_event(self, event: Row) -> Row:
        with self._lock:
            self._check()
            identity = event.get("event_id")
            key = (event["site_key"], identity)
            if identity is not None and key in self._event_ids:
                raise ValueError("Event identity already exists")
            previous, length = self._sequence, len(self._events)
            value = {**copy.deepcopy(event), "id": previous + 1}

            def undo() -> None:
                del self._events[length:]
                self._sequence = previous
                if identity is not None:
                    self._event_ids.discard((value["site_key"], identity))

            self._remember(undo)
            self._sequence = previous + 1
            self._events.append(value)
            if identity is not None:
                self._event_ids.add((event["site_key"], identity))
            return copy.deepcopy(value)

    def iter_events(self, site: str | None = None, path: str | None = None) -> Iterator[Row]:
        with self._lock:
            self._check()
            rows = copy.deepcopy(
                [
                    e
                    for e in self._events
                    if (site is None or e["site_key"] == site) and (path is None or e["path"] == path)
                ]
            )
        yield from rows

    def get_session(self, site: str, session_id: str) -> Row | None:
        with self._lock:
            self._check()
            return copy.deepcopy(self._sessions.get((site, session_id)))

    def put_session(self, session: Row) -> None:
        with self._lock:
            self._check()
            key = (session["site_key"], session["session_id"])
            previous = self._sessions.get(key)
            value = copy.deepcopy(session)

            def undo() -> None:
                if previous is None:
                    self._sessions.pop(key, None)
                else:
                    self._sessions[key] = previous

            self._remember(undo)
            self._sessions[key] = value

    def sessions(self) -> list[Row]:
        with self._lock:
            self._check()
            return copy.deepcopy(list(self._sessions.values()))

    def append_ping(self, ping: Row) -> Row:
        with self._lock:
            self._check()
            previous, length = self._ping_sequence, len(self._pings)
            value = {**copy.deepcopy(ping), "id": previous + 1}

            def undo() -> None:
                del self._pings[length:]
                self._ping_sequence = previous

            self._remember(undo)
            self._ping_sequence = previous + 1
            self._pings.append(value)
            return copy.deepcopy(value)

    def pings(self) -> list[Row]:
        with self._lock:
            self._check()
            return copy.deepcopy(self._pings)

    def prune(self, cutoffs: dict[str, int], *, dry_run: bool = False) -> dict[str, int]:
        with self.transaction():
            pointer = {
                e["id"] for e in self._events if e["kind"] == "pointer" and e["occurred_at"] < cutoffs["pointer"]
            }
            events = {e["id"] for e in self._events if e["id"] not in pointer and e["occurred_at"] < cutoffs["events"]}
            pings = {e["id"] for e in self._pings if e["pinged_at"] < cutoffs["pings"]}
            sessions = {key for key, row in self._sessions.items() if row["last_event_at"] < cutoffs["sessions"]}
            receipts = {key for key, row in self._receipts.items() if row[0] < cutoffs["receipts"]}
            counts = {
                "pointer": len(pointer),
                "events": len(events),
                "pings": len(pings),
                "sessions": len(sessions),
                "receipts": len(receipts),
            }
            if not dry_run:
                old = (self._events, self._event_ids, self._pings, self._sessions, self._receipts)
                kept_events = [e for e in self._events if e["id"] not in pointer | events]
                kept_ids = {(e["site_key"], e["event_id"]) for e in kept_events if e.get("event_id") is not None}
                kept_pings = [e for e in self._pings if e["id"] not in pings]
                kept_sessions = {key: value for key, value in self._sessions.items() if key not in sessions}
                kept_receipts = {key: value for key, value in self._receipts.items() if key not in receipts}

                def restore_collections() -> None:
                    self._events, self._event_ids, self._pings, self._sessions, self._receipts = old

                self._remember(restore_collections)
                self._events, self._event_ids, self._pings = kept_events, kept_ids, kept_pings
                self._sessions, self._receipts = kept_sessions, kept_receipts
            return counts

    def close(self) -> None:
        with self._lock:
            self._closed = True

    def __enter__(self) -> MemoryStore:
        self._check()
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class SQLiteStore:
    """One connection per instance; separate instances coordinate through SQLite.

    BEGIN IMMEDIATE serializes the read/check/write identity transaction. WAL
    permits other connections to read while a writer works. No database URL or
    inherited environment value is consulted.
    """

    def __init__(
        self, path: str | Path = ":memory:", *, timeout_seconds: float = 30.0, scan_page_size: int = 1000
    ) -> None:
        if not 0 < timeout_seconds < float("inf") or type(scan_page_size) is not int or scan_page_size < 1:
            raise ValueError("SQLite timeout/page size must be positive and finite")
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(
            str(path), timeout=timeout_seconds, isolation_level=None, check_same_thread=False
        )
        self._page = scan_page_size
        self._savepoint = 0
        self._connection.execute("PRAGMA journal_mode=WAL")
        self._connection.execute("PRAGMA foreign_keys=ON")
        self._connection.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, site_key TEXT NOT NULL, path TEXT NOT NULL,
                kind TEXT NOT NULL, event_id TEXT, occurred_at INTEGER NOT NULL, body TEXT NOT NULL,
                UNIQUE(site_key,event_id));
            CREATE INDEX IF NOT EXISTS event_lookup ON events(site_key,path,occurred_at);
            CREATE TABLE IF NOT EXISTS receipts (
                site_key TEXT NOT NULL, batch_id TEXT NOT NULL, received_at INTEGER NOT NULL,
                body TEXT NOT NULL, PRIMARY KEY(site_key,batch_id));
            CREATE TABLE IF NOT EXISTS sessions (
                site_key TEXT NOT NULL, session_id TEXT NOT NULL, last_event_at INTEGER NOT NULL,
                body TEXT NOT NULL, PRIMARY KEY(site_key,session_id));
            CREATE TABLE IF NOT EXISTS pings (
                id INTEGER PRIMARY KEY AUTOINCREMENT, pinged_at INTEGER NOT NULL, body TEXT NOT NULL);
        """)

    @contextmanager
    def transaction(self) -> Iterator[None]:
        with self._lock:
            nested = self._connection.in_transaction
            self._savepoint += 1
            savepoint = f"nested_{self._savepoint}"
            self._connection.execute(f"SAVEPOINT {savepoint}" if nested else "BEGIN IMMEDIATE")
            try:
                yield
                self._connection.execute(f"RELEASE SAVEPOINT {savepoint}" if nested else "COMMIT")
            except BaseException:
                self._connection.execute(f"ROLLBACK TO SAVEPOINT {savepoint}" if nested else "ROLLBACK")
                if nested:
                    self._connection.execute(f"RELEASE SAVEPOINT {savepoint}")
                raise

    @staticmethod
    def _dump(row: Row) -> str:
        return json.dumps(row, ensure_ascii=False, allow_nan=False, separators=(",", ":"))

    @staticmethod
    def _load(raw: str) -> Row:
        value: object = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError("Stored row is not a JSON object")
        return cast(Row, value)

    def get_receipt(self, site: str, batch_id: str) -> Row | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT body FROM receipts WHERE site_key=? AND batch_id=?", (site, batch_id)
            ).fetchone()
            return self._load(row[0]) if row is not None else None

    def put_receipt(self, site: str, batch_id: str, result: Row, received_at: int) -> None:
        with self._lock:
            self._connection.execute(
                "INSERT INTO receipts VALUES(?,?,?,?)", (site, batch_id, received_at, self._dump(result))
            )

    def has_event(self, site: str, event_id: str) -> bool:
        with self._lock:
            return (
                self._connection.execute(
                    "SELECT 1 FROM events WHERE site_key=? AND event_id=?", (site, event_id)
                ).fetchone()
                is not None
            )

    def append_event(self, event: Row) -> Row:
        with self._lock:
            cursor = self._connection.execute(
                "INSERT INTO events(site_key,path,kind,event_id,occurred_at,body) VALUES(?,?,?,?,?,?)",
                (
                    event["site_key"],
                    event["path"],
                    event["kind"],
                    event.get("event_id"),
                    event["occurred_at"],
                    self._dump(event),
                ),
            )
            return {**copy.deepcopy(event), "id": cursor.lastrowid}

    def iter_events(self, site: str | None = None, path: str | None = None) -> Iterator[Row]:
        """Finite ID-ordered pages, without a scan-owned lock while yielding.

        The ceiling is captured when first advanced. New IDs beyond that ceiling
        are excluded. Rows pruned before their page is fetched are skipped;
        already buffered rows may still be yielded. This is not one historical
        database snapshot. IDs in new stores are never reused after pruning.
        An explicit enclosing transaction still owns its transaction lock.
        Keep the store open until iteration ends.
        """
        where = ["id > ?", "id <= ?"]
        args: list[str] = []
        for column, value in [("site_key", site), ("path", path)]:
            if value is not None:
                where.append(column + "=?")
                args.append(value)
        query = "SELECT id,body FROM events WHERE " + " AND ".join(where) + " ORDER BY id LIMIT ?"
        with self._lock:
            ceiling = self._connection.execute("SELECT COALESCE(MAX(id),0) FROM events").fetchone()[0]
        last = 0
        while True:
            with self._lock:
                rows = self._connection.execute(query, (last, ceiling, *args, self._page)).fetchall()
            if not rows:
                return
            for identifier, raw in rows:
                last = identifier
                yield {**self._load(raw), "id": identifier}

    def get_session(self, site: str, session_id: str) -> Row | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT body FROM sessions WHERE site_key=? AND session_id=?", (site, session_id)
            ).fetchone()
            return self._load(row[0]) if row is not None else None

    def put_session(self, session: Row) -> None:
        with self._lock:
            self._connection.execute(
                """INSERT INTO sessions VALUES(?,?,?,?)
                ON CONFLICT(site_key,session_id) DO UPDATE SET
                last_event_at=excluded.last_event_at,body=excluded.body""",
                (session["site_key"], session["session_id"], session["last_event_at"], self._dump(session)),
            )

    def sessions(self) -> list[Row]:
        with self._lock:
            return [self._load(row[0]) for row in self._connection.execute("SELECT body FROM sessions")]

    def append_ping(self, ping: Row) -> Row:
        with self._lock:
            cursor = self._connection.execute(
                "INSERT INTO pings(pinged_at,body) VALUES(?,?)", (ping["pinged_at"], self._dump(ping))
            )
            return {**copy.deepcopy(ping), "id": cursor.lastrowid}

    def pings(self) -> list[Row]:
        with self._lock:
            return [
                {**self._load(row[1]), "id": row[0]}
                for row in self._connection.execute("SELECT id,body FROM pings ORDER BY id")
            ]

    def prune(self, cutoffs: dict[str, int], *, dry_run: bool = False) -> dict[str, int]:
        predicates = [
            ("pointer", "events", "kind='pointer' AND occurred_at < ?", (cutoffs["pointer"],)),
            (
                "events",
                "events",
                "occurred_at < ? AND NOT(kind='pointer' AND occurred_at < ?)",
                (cutoffs["events"], cutoffs["pointer"]),
            ),
            ("pings", "pings", "pinged_at < ?", (cutoffs["pings"],)),
            ("sessions", "sessions", "last_event_at < ?", (cutoffs["sessions"],)),
            ("receipts", "receipts", "received_at < ?", (cutoffs["receipts"],)),
        ]
        counts = {}
        with self.transaction():
            for label, table, where, args in predicates:
                counts[label] = self._connection.execute(
                    f"SELECT COUNT(*) FROM {table} WHERE {where}", args
                ).fetchone()[0]
                if not dry_run:
                    while True:
                        deleted = self._connection.execute(
                            f"DELETE FROM {table} WHERE rowid IN "
                            f"(SELECT rowid FROM {table} WHERE {where} ORDER BY rowid LIMIT ?)",
                            (*args, self._page),
                        ).rowcount
                        if deleted < self._page:
                            break
        return counts

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> SQLiteStore:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()
