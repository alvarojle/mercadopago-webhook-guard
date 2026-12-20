# mercadopago-webhook-guard

[![PyPI version](https://img.shields.io/pypi/v/mercadopago-webhook-guard.svg)](https://pypi.org/project/mercadopago-webhook-guard/)
[![CI](https://github.com/alvarojle/mercadopago-webhook-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/alvarojle/mercadopago-webhook-guard/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-3776AB.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Zero-dependency core library for **Mercado Pago webhook security and idempotency** in Python, with an optional **FastAPI dependency**, pluggable deduplication stores (**In-Memory**, **SQLite**, **Redis**), and a **local signing CLI**.

## Why this exists

Integrating Mercado Pago webhooks in production usually fails in three subtle places:

1. **Manifest normalization mistakes:** Mercado Pago builds the HMAC-SHA256 manifest strictly from present parameters (`id:<lower>;request-id:<req>;ts:<ts>;`).
2. **Replay attacks:** Validating HMAC without checking timestamp skew (`ts`) allows old signed requests to be replayed indefinitely.
3. **Duplicate delivery retries:** Mercado Pago retries webhooks on timeouts or transient network failures. Without atomic idempotency locking, handlers can activate plans twice or double-credit balances.

`mercadopago-webhook-guard` packages all three safeguards into a small, typed, tested library.

## Installation

```bash
# Core library (zero runtime dependencies)
pip install mercadopago-webhook-guard

# With FastAPI adapter and/or Redis store
pip install "mercadopago-webhook-guard[fastapi,redis]"
```

## Quick Start (FastAPI)

```python
import os
import redis
from fastapi import Depends, FastAPI
from mercadopago_webhook_guard import RedisIdempotencyStore, WebhookEvent
from mercadopago_webhook_guard.fastapi import FastAPIWebhookGuard

app = FastAPI()

redis_client = redis.Redis.from_url(os.environ["REDIS_URL"])
mp_guard = FastAPIWebhookGuard(
    secret=os.environ["MP_WEBHOOK_SECRET"],
    store=RedisIdempotencyStore(redis_client),
    max_age_seconds=300,
    idempotency_ttl_seconds=86_400,
)

@app.post("/webhooks/mercadopago")
async def mercadopago_webhook(event: WebhookEvent = Depends(mp_guard)):
    try:
        # Process payment/subscription update safely
        return {"status": "accepted", "data_id": event.data_id}
    except Exception:
        # Release lock if downstream processing fails and you want MP to retry
        mp_guard.guard.release(event)
        raise
```

## Framework-Agnostic Usage (Django, Flask, AWS Lambda)

```python
from mercadopago_webhook_guard import (
    DuplicateWebhookError,
    SQLiteIdempotencyStore,
    WebhookGuard,
)

guard = WebhookGuard(
    secret="your-mp-secret",
    store=SQLiteIdempotencyStore("webhooks.sqlite3"),
    max_age_seconds=300,
)

try:
    event = guard.verify_and_parse(
        headers=request_headers,
        query_params=request_query_params,
        payload=request_json,
    )
except DuplicateWebhookError:
    # Already processed; acknowledge cleanly
    pass
```

## Local Testing CLI

Generate a valid signed webhook request and ready-to-run `curl` command without exposing your local server:

```bash
mp-webhook-guard sign \
  --secret "my-local-secret" \
  --data-id "123456789" \
  --url "http://localhost:8000/webhooks/mercadopago"
```

Verify an existing `x-signature` header from logs:

```bash
mp-webhook-guard verify \
  --secret "my-local-secret" \
  --signature "ts=1750000000,v1=..." \
  --data-id "123456789" \
  --request-id "req-123"
```

## Idempotency Stores

| Store | Dependencies | Best for |
| :--- | :--- | :--- |
| `InMemoryIdempotencyStore` | None | Unit tests and single-process prototypes |
| `SQLiteIdempotencyStore` | None (stdlib `sqlite3`) | Single-node services needing durable persistence across restarts |
| `RedisIdempotencyStore` | `redis` | Multi-replica production deployments (`SET NX EX`) |
| Custom (`IdempotencyStore` protocol) | Any | PostgreSQL `INSERT ... ON CONFLICT DO NOTHING` or DynamoDB |

## Development

```bash
pip install -e ".[dev]"
ruff check src tests
pytest
```

## License

MIT
