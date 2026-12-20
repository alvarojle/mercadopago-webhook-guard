"""Pluggable idempotency stores for webhook deduplication."""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Protocol


class IdempotencyStore(Protocol):
    """Contract for idempotency backends used by WebhookGuard."""

    def acquire(self, key: str, ttl_seconds: int) -> bool:
        """Atomically claim `key` for `ttl_seconds`. Returns False if already claimed."""
        ...

    def release(self, key: str) -> None:
        """Release a previously acquired key (for example, when downstream processing fails)."""
        ...


class InMemoryIdempotencyStore:
    """Thread-safe in-memory TTL store suitable for tests and single-process apps."""

    def __init__(self, clock: Any = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: dict[str, float] = {}

    def acquire(self, key: str, ttl_seconds: int) -> bool:
        now = float(self._clock())
        with self._lock:
            self._prune_expired(now)
            expires_at = self._entries.get(key)
            if expires_at is not None and expires_at > now:
                return False
            self._entries[key] = now + max(1, ttl_seconds)
            return True

    def release(self, key: str) -> None:
        with self._lock:
            self._entries.pop(key, None)

    def _prune_expired(self, now: float) -> None:
        expired = [k for k, exp in self._entries.items() if exp <= now]
        for k in expired:
            del self._entries[k]


class SQLiteIdempotencyStore:
    """Zero-dependency persistent idempotency store backed by SQLite."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS webhook_idempotency (
                    key TEXT PRIMARY KEY,
                    expires_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_webhook_idempotency_exp "
                "ON webhook_idempotency(expires_at)"
            )
            self._conn.commit()

    def acquire(self, key: str, ttl_seconds: int) -> bool:
        now = time.time()
        expires_at = now + max(1, ttl_seconds)
        with self._lock:
            self._conn.execute("DELETE FROM webhook_idempotency WHERE expires_at <= ?", (now,))
            cursor = self._conn.execute(
                "INSERT OR IGNORE INTO webhook_idempotency (key, expires_at) VALUES (?, ?)",
                (key, expires_at),
            )
            self._conn.commit()
            return cursor.rowcount == 1

    def release(self, key: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM webhook_idempotency WHERE key = ?", (key,))
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class RedisIdempotencyStore:
    """Distributed idempotency store using atomic Redis `SET key 1 NX EX ttl`."""

    def __init__(self, redis_client: Any, key_prefix: str = "mp:webhook:idemp:") -> None:
        self._client = redis_client
        self._prefix = key_prefix

    def _prefixed(self, key: str) -> str:
        return f"{self._prefix}{key}"

    def acquire(self, key: str, ttl_seconds: int) -> bool:
        result = self._client.set(self._prefixed(key), "1", nx=True, ex=max(1, ttl_seconds))
        return bool(result)

    def release(self, key: str) -> None:
        self._client.delete(self._prefixed(key))
