"""Dependency-free interaction analytics server."""

from .asgi import ASGIApp
from .config import Config, Limits, Retention
from .core import CORE_NAMES, EnvelopeError, Heuristics, IngestResult, cors_headers
from .paths import SECRET_WORDS, PathRedactor, redact_path, redact_url
from .stores import MemoryStore, SQLiteStore, Store

__version__ = "0.2.0"

__all__ = [
    "CORE_NAMES",
    "SECRET_WORDS",
    "ASGIApp",
    "Config",
    "EnvelopeError",
    "Heuristics",
    "IngestResult",
    "Limits",
    "MemoryStore",
    "PathRedactor",
    "Retention",
    "SQLiteStore",
    "Store",
    "cors_headers",
    "redact_path",
    "redact_url",
]
