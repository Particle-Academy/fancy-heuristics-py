"""Behavioral and operation-count controls for transaction/scan safety."""

import copy
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from fancy_heuristics import Heuristics, SQLiteStore, Store
from tests.helpers import DAY, NOW, batch


def test_transaction_copy_work_is_bounded_by_batch_not_stored_history(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_copy = copy.deepcopy
    copied = [0]

    def rows(value: Any) -> int:
        if isinstance(value, dict):
            if {"site_key", "kind", "occurred_at"} <= value.keys():
                return 1
            return sum(rows(item) for item in value.values())
        if isinstance(value, (list, tuple)):
            return sum(rows(item) for item in value)
        return 0

    def measured(value: Any, *args: Any, **kwargs: Any) -> Any:
        copied[0] += rows(value)
        return real_copy(value, *args, **kwargs)

    monkeypatch.setattr(copy, "deepcopy", measured)
    engine = Heuristics(store, clock=lambda: NOW)

    def ingest_ten(prefix: str) -> int:
        value = batch(batch_id=prefix)
        value["events"] = [{**value["events"][0], "eventId": f"{prefix}-{index}"} for index in range(10)]
        copied[0] = 0
        assert engine.ingest(value).accepted == 10
        return copied[0]

    empty_cost = ingest_ten("empty")
    with store.transaction():
        for _ in range(5000):
            store.append_event({"site_key": "history", "kind": "pageview", "path": "/", "occurred_at": NOW})
    history_cost = ingest_ten("history")
    print(f"{type(store).__name__}: copied event rows, empty={empty_cost}, history5000={history_cost}")
    assert empty_cost <= 30
    assert history_cost <= empty_cost + 2, (empty_cost, history_cost)


def test_inner_rollback_preserves_outer_transaction(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    with store.transaction():
        engine.ingest(batch(event_id="first", batch_id="first"))
        with pytest.raises(RuntimeError, match="inner"), store.transaction():
            engine.ingest(batch(event_id="middle", batch_id="middle"))
            raise RuntimeError("inner")
        engine.ingest(batch(event_id="last", batch_id="last"))
    assert [row["event_id"] for row in store.iter_events()] == ["first", "last"]
    assert store.sessions()[0]["events"] == 2
    assert store.get_receipt("site-a", "middle") is None


def test_outer_rollback_undoes_successful_nested_transaction(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    with pytest.raises(RuntimeError, match="outer"), store.transaction():
        engine.ingest(batch(event_id="first", batch_id="first"))
        with store.transaction():
            engine.ingest(batch(event_id="second", batch_id="second"))
        raise RuntimeError("outer")
    assert list(store.iter_events()) == [] and store.sessions() == []
    assert store.get_receipt("site-a", "first") is None
    assert store.get_receipt("site-a", "second") is None


def test_outer_rollback_restores_pruned_collections(store: Store) -> None:
    engine = Heuristics(store, clock=lambda: NOW)
    engine.ingest(batch(ts=NOW - 500 * DAY), public=False)
    store.append_ping({"site_key": "a", "pinged_at": NOW - 100 * DAY, "ip_hash": None})
    before = (list(store.iter_events()), store.sessions(), store.pings())
    with pytest.raises(RuntimeError, match="after prune"), store.transaction():
        engine.prune()
        raise RuntimeError("after prune")
    assert (list(store.iter_events()), store.sessions(), store.pings()) == before


def test_paused_sqlite_scan_allows_another_threads_write(tmp_path: Path) -> None:
    with SQLiteStore(tmp_path / "pages.sqlite", scan_page_size=1) as store:
        for _ in range(3):
            store.append_event({"site_key": "a", "kind": "pageview", "path": "/", "occurred_at": NOW})
        scan = store.iter_events()
        first = next(scan)

        def write() -> bool:
            # A nonblocking acquisition distinguishes a held generator lock
            # from host slowness; no wall-clock performance assertion.
            if not store._lock.acquire(blocking=False):
                return False
            store._lock.release()
            store.append_event({"site_key": "a", "kind": "pageview", "path": "/new", "occurred_at": NOW})
            return True

        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                assert pool.submit(write).result(timeout=10)
            assert [first["id"], *[row["id"] for row in scan]] == [1, 2, 3]
        finally:
            scan.close()
        assert len(list(store.iter_events())) == 4


def test_sqlite_scan_excludes_new_ids_and_skips_rows_pruned_before_the_next_page(tmp_path: Path) -> None:
    with SQLiteStore(tmp_path / "pruned-pages.sqlite", scan_page_size=1) as store:
        store.append_event({"site_key": "a", "kind": "pageview", "path": "/", "occurred_at": NOW})
        for _ in range(2):
            store.append_event({"site_key": "a", "kind": "pageview", "path": "/old", "occurred_at": NOW - 100 * DAY})
        scan = store.iter_events()
        assert next(scan)["id"] == 1
        assert Heuristics(store, clock=lambda: NOW).prune()["events"] == 2
        added = store.append_event({"site_key": "a", "kind": "pageview", "path": "/new", "occurred_at": NOW})
        assert added["id"] == 4
        assert list(scan) == []
