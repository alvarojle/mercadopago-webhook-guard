"""End-to-end tests for WebhookGuard, FastAPI integration (when installed), and CLI."""

from typing import Annotated

import pytest

from mercadopago_webhook_guard import (
    DuplicateWebhookError,
    InMemoryIdempotencyStore,
    WebhookGuard,
    generate_signature_header,
)
from mercadopago_webhook_guard.cli import main as cli_main


def test_webhook_guard_parses_deduplicates_and_releases():
    secret = "prod-secret"
    ts = 1_750_000_000
    sig, _ = generate_signature_header(
        secret=secret,
        data_id="888777",
        request_id="req-abc-123",
        ts=ts,
    )
    guard = WebhookGuard(secret=secret, store=InMemoryIdempotencyStore(), max_age_seconds=300)

    headers = {"X-Signature": sig, "X-Request-Id": "req-abc-123"}
    query = {"data.id": "888777"}
    payload = {
        "id": 99001,
        "type": "payment",
        "action": "payment.updated",
        "live_mode": True,
        "user_id": 1234567,
        "api_version": "v1",
        "data": {"id": "888777"},
    }

    event = guard.verify_and_parse(headers=headers, query_params=query, payload=payload, now=ts + 5)
    assert event.data_id == "888777"
    assert event.event_type == "payment"
    assert event.action == "payment.updated"
    assert event.idempotency_key == "req:req-abc-123"

    # Second identical delivery is rejected as duplicate
    with pytest.raises(DuplicateWebhookError):
        guard.verify_and_parse(headers=headers, query_params=query, payload=payload, now=ts + 10)

    # Releasing after a failed handler allows Mercado Pago's retry to succeed
    guard.release(event)
    retried = guard.verify_and_parse(
        headers=headers,
        query_params=query,
        payload=payload,
        now=ts + 20,
    )
    assert retried.idempotency_key == event.idempotency_key


def test_cli_sign_and_verify(capsys: pytest.CaptureFixture[str]):
    exit_sign = cli_main(
        [
            "sign",
            "--secret",
            "cli-secret",
            "--data-id",
            "445566",
            "--request-id",
            "req-cli-1",
            "--ts",
            "1750000000",
        ]
    )
    assert exit_sign == 0
    out = capsys.readouterr().out
    sig_line = [line for line in out.splitlines() if line.startswith("x-signature: ")][0]
    sig_value = sig_line.split("x-signature: ", 1)[1].strip()

    exit_verify = cli_main(
        [
            "verify",
            "--secret",
            "cli-secret",
            "--signature",
            sig_value,
            "--data-id",
            "445566",
            "--request-id",
            "req-cli-1",
        ]
    )
    assert exit_verify == 0
    assert "VALID" in capsys.readouterr().out

    exit_bad = cli_main(
        [
            "verify",
            "--secret",
            "wrong-secret",
            "--signature",
            sig_value,
            "--data-id",
            "445566",
            "--request-id",
            "req-cli-1",
        ]
    )
    assert exit_bad == 1


def test_fastapi_adapter_if_installed():
    fastapi = pytest.importorskip("fastapi")
    testclient = pytest.importorskip("fastapi.testclient")

    from mercadopago_webhook_guard import WebhookEvent
    from mercadopago_webhook_guard.fastapi import FastAPIWebhookGuard

    app = fastapi.FastAPI()
    mp_guard = FastAPIWebhookGuard(secret="fastapi-secret", max_age_seconds=None)

    @app.post("/webhooks/mp")
    async def endpoint(event: Annotated[WebhookEvent, fastapi.Depends(mp_guard)]):
        return {"ok": True, "data_id": event.data_id, "key": event.idempotency_key}

    client = testclient.TestClient(app)
    sig, _ = generate_signature_header(
        secret="fastapi-secret",
        data_id="777",
        request_id="req-fa-1",
        ts=1_750_000_000,
    )

    resp1 = client.post(
        "/webhooks/mp?data.id=777",
        headers={"x-signature": sig, "x-request-id": "req-fa-1"},
        json={"type": "payment", "action": "payment.created", "data": {"id": "777"}},
    )
    assert resp1.status_code == 200
    assert resp1.json()["data_id"] == "777"

    resp_dup = client.post(
        "/webhooks/mp?data.id=777",
        headers={"x-signature": sig, "x-request-id": "req-fa-1"},
        json={"type": "payment", "action": "payment.created", "data": {"id": "777"}},
    )
    assert resp_dup.status_code == 409

    resp_bad = client.post(
        "/webhooks/mp?data.id=777",
        headers={"x-signature": "ts=1750000000,v1=invalid", "x-request-id": "req-fa-2"},
        json={"type": "payment", "data": {"id": "777"}},
    )
    assert resp_bad.status_code == 401
