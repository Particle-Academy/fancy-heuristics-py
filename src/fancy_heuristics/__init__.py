"""Dependency-free interaction analytics server."""

from .asgi import ASGIApp
from .config import Config, Limits, Retention
from .core import CORE_NAMES, EnvelopeError, Heuristics, IngestResult, cors_headers
from .stores import MemoryStore, SQLiteStore, Store

__version__ = "0.1.0"

__all__ = [
    "CORE_NAMES",
    "ASGIApp",
    "Config",
    "EnvelopeError",
    "Heuristics",
    "IngestResult",
    "Limits",
    "MemoryStore",
    "Retention",
    "SQLiteStore",
    "Store",
    "cors_headers",
]
