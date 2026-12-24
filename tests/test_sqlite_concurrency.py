from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from fancy_heuristics import Heuristics, SQLiteStore
from tests.helpers import NOW, batch


@pytest.mark.parametrize("same_batch", [True, False], ids=["same-batch", "same-event"])
def test_two_connections_serialize_identity_and_rollup(tmp_path: Path, same_batch: bool) -> None:
    path = tmp_path / "writers.sqlite"
    with SQLiteStore(path) as store:
        assert list(store.iter_events()) == []
    barrier = Barrier(2)

    def write(index: int) -> dict[str, object]:
        with SQLiteStore(path) as store:
            engine = Heuristics(store, clock=lambda: NOW)
            value = batch(batch_id="same" if same_batch else str(index))
            barrier.wait(timeout=10)
            return engine.ingest(value).to_response()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(write, [0, 1]))
    with SQLiteStore(path) as store:
        assert len(list(store.iter_events())) == 1
        assert store.sessions()[0]["events"] == 1
        assert store.sessions()[0]["pageviews"] == 1
    if same_batch:
        assert sorted(result["replayed"] for result in results) == [False, True]
        assert [result["accepted"] for result in results] == [1, 1]
    else:
        assert sorted(result["accepted"] for result in results) == [0, 1]
        assert sorted(result["rejected"] for result in results) == [0, 1]
