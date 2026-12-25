"""Explicit host-owned limits; no environment variables are read implicitly."""

from dataclasses import dataclass, field, fields

from .paths import SECRET_WORDS


@dataclass(frozen=True)
class Limits:
    max_events_per_batch: int = 500
    max_key_length: int = 128
    max_path_length: int = 255
    max_label_length: int = 120
    max_target_id_length: int = 128
    max_meta_keys: int = 16
    max_meta_bytes: int = 2048
    max_future_skew_seconds: int = 86400
    max_past_skew_seconds: int = 30 * 86400
    max_dwell_ms: int = 3600000
    max_coordinate: int = 100000
    max_scroll_pct: int = 100
    max_name_length: int = 64
    max_meta_key_length: int = 40
    max_target_handle_length: int = 64
    max_target_role_length: int = 32
    max_target_instance_length: int = 128
    max_target_name_length: int = 60
    max_route_name_length: int = 128
    max_route_pattern_length: int = 255
    max_title_length: int = 120
    max_user_agent_length: int = 255
    max_pixel_style_length: int = 255
    max_pixel_mode_length: int = 255
    min_hex_id_length: int = 16
    max_context_value_length: int = 255

    def __post_init__(self) -> None:
        for item in fields(self):
            value = getattr(self, item.name)
            minimum = 0 if item.name.startswith(("max_future_", "max_past_")) else 1
            if type(value) is not int or value < minimum:
                raise ValueError(f"{item.name} must be an integer >= {minimum}")


@dataclass(frozen=True)
class Retention:
    events_days: int = 90
    pointer_days: int = 14
    pings_days: int = 90
    sessions_days: int = 395
    receipts_days: int = 7

    def __post_init__(self) -> None:
        for item in fields(self):
            value = getattr(self, item.name)
            if type(value) is not int or value < 1:
                raise ValueError(f"{item.name} must be a positive integer")


@dataclass(frozen=True)
class Config:
    limits: Limits = field(default_factory=Limits)
    retention: Retention = field(default_factory=Retention)
    names: tuple[str, ...] = ()
    allowed_origins: tuple[str, ...] = ("*",)
    cors_enabled: bool = True
    cors_max_age: int = 86400
    prefix: str = "/heuristics"
    grid_size: int = 24
    ip_hash_key: bytes | None = field(default=None, repr=False)
    max_body_bytes: int = 1048576
    max_body_chunks: int = 1024
    max_json_depth: int = 64
    body_timeout_seconds: float = 30.0
    throttle_requests: int = 120
    throttle_period_seconds: float = 60.0
    throttle_max_clients: int = 10000
    redact: bool = True
    secret_words: tuple[str, ...] = SECRET_WORDS

    def __post_init__(self) -> None:
        if type(self.redact) is not bool:
            raise TypeError("redact must be a boolean")
        if not isinstance(self.secret_words, tuple) or any(not isinstance(word, str) for word in self.secret_words):
            raise TypeError("secret_words must be a tuple of strings")
        for name in ["grid_size", "max_body_bytes", "max_body_chunks", "max_json_depth", "throttle_max_clients"]:
            if type(getattr(self, name)) is not int or getattr(self, name) < 1:
                raise ValueError(f"{name} must be a positive integer")
        if type(self.throttle_requests) is not int or self.throttle_requests < 0:
            raise ValueError("throttle_requests must be a nonnegative integer; zero disables throttling")
        if type(self.cors_max_age) is not int or self.cors_max_age < 0:
            raise ValueError("cors_max_age must be a nonnegative integer")
        if not 0 < self.body_timeout_seconds < float("inf") or not 0 < self.throttle_period_seconds < float("inf"):
            raise ValueError("timeout and throttle period must be positive and finite")
        if not self.prefix.startswith("/") or self.prefix.endswith("/") or any(c in self.prefix for c in "?#\r\n"):
            raise ValueError("prefix must be an absolute path without a trailing slash, query or fragment")
        if self.ip_hash_key is not None and not isinstance(self.ip_hash_key, bytes):
            raise TypeError("ip_hash_key must be bytes or None")
        if not isinstance(self.names, tuple) or not isinstance(self.allowed_origins, tuple):
            raise TypeError("names and allowed_origins must be tuples")
