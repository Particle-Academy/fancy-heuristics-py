from collections.abc import Iterator
from pathlib import Path

import pytest

from fancy_heuristics import MemoryStore, SQLiteStore, Store


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--conformance-dev-version",
        help="Explicit metadata version of an unreleased local shared-suite wheel; record its commit and hash.",
    )


@pytest.fixture(params=["memory", "sqlite"], ids=["memory", "sqlite"])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Store]:
    value = MemoryStore() if request.param == "memory" else SQLiteStore(tmp_path / "analytics.sqlite")
    yield value
    value.close()
