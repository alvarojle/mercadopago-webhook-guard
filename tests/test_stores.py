"""Unit tests for pluggable idempotency stores."""

from pathlib import Path

from mercadopago_webhook_guard import (
    InMemoryIdempotencyStore,
    RedisIdempotencyStore,
    SQLiteIdempotencyStore,
)


def test_in_memory_store_ttl_and_release():
    now = [100.0]
    store = InMemoryIdempotencyStore(clock=lambda: now[0])

    assert store.acquire("req:1", ttl_seconds=10) is True
    assert store.acquire("req:1", ttl_seconds=10) is False

    now[0] = 111.0
    assert store.acquire("req:1", ttl_seconds=10) is True

    store.release("req:1")
    assert store.acquire("req:1", ttl_seconds=10) is True


def test_sqlite_store_persists_across_reopen(tmp_path: Path):
    db_file = tmp_path / "idemp.sqlite3"
    store1 = SQLiteIdempotencyStore(db_file)
    assert store1.acquire("req:sqlite-1", ttl_seconds=3600) is True
    assert store1.acquire("req:sqlite-1", ttl_seconds=3600) is False
    store1.close()

    store2 = SQLiteIdempotencyStore(db_file)
    assert store2.acquire("req:sqlite-1", ttl_seconds=3600) is False
    store2.release("req:sqlite-1")
    assert store2.acquire("req:sqlite-1", ttl_seconds=3600) is True
    store2.close()


class _FakeRedis:
    def __init__(self) -> None:
        self.data: dict[str, str] = {}

    def set(self, key: str, value: str, nx: bool = False, ex: int | None = None):
        if nx and key in self.data:
            return None
        self.data[key] = value
        return True

    def delete(self, key: str) -> int:
        return 1 if self.data.pop(key, None) is not None else 0


def test_redis_store_uses_atomic_set_nx():
    fake = _FakeRedis()
    store = RedisIdempotencyStore(fake, key_prefix="test:")

    assert store.acquire("req:redis-1", ttl_seconds=60) is True
    assert store.acquire("req:redis-1", ttl_seconds=60) is False
    assert "test:req:redis-1" in fake.data

    store.release("req:redis-1")
    assert store.acquire("req:redis-1", ttl_seconds=60) is True
