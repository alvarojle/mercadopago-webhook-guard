"""Framework-agnostic Mercado Pago webhook guard."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from .exceptions import DuplicateWebhookError
from .models import WebhookEvent
from .signature import verify_signature
from .stores import IdempotencyStore, InMemoryIdempotencyStore


def _get_header_ci(headers: Mapping[str, str], target: str) -> str | None:
    target_lower = target.lower()
    for key, value in headers.items():
        if key.lower() == target_lower:
            return value
    return None


def _extract_data_id(
    query_params: Mapping[str, Any] | None,
    payload: Mapping[str, Any] | None,
) -> str | None:
    if query_params:
        for candidate in ("data.id", "id"):
            val = query_params.get(candidate)
            if val is not None and str(val).strip():
                return str(val).strip()

    if payload:
        data = payload.get("data")
        if isinstance(data, Mapping) and data.get("id") is not None:
            val = str(data["id"]).strip()
            if val:
                return val
        if payload.get("id") is not None:
            val = str(payload["id"]).strip()
            if val:
                return val

    return None


def _build_idempotency_key(
    *,
    request_id: str | None,
    data_id: str | None,
    action: str | None,
    event_id: str | None,
    timestamp: int,
) -> str:
    if request_id:
        return f"req:{request_id}"
    raw = f"{event_id or ''}:{data_id or ''}:{action or ''}:{timestamp}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
    return f"evt:{digest}"


class WebhookGuard:
    """Verify Mercado Pago webhook signatures and enforce idempotency."""

    def __init__(
        self,
        *,
        secret: str,
        store: IdempotencyStore | None = None,
        max_age_seconds: int | None = 300,
        idempotency_ttl_seconds: int = 86_400,
    ) -> None:
        if not secret:
            raise ValueError("WebhookGuard requires a non-empty secret.")
        self.secret = secret
        self.store: IdempotencyStore | None = (
            store if store is not None else InMemoryIdempotencyStore()
        )
        self.max_age_seconds = max_age_seconds
        self.idempotency_ttl_seconds = idempotency_ttl_seconds

    def verify_and_parse(
        self,
        *,
        headers: Mapping[str, str],
        query_params: Mapping[str, Any] | None = None,
        payload: Mapping[str, Any] | None = None,
        now: int | None = None,
    ) -> WebhookEvent:
        """Verify HMAC signature, check replay skew, claim idempotency key, and return event."""
        x_signature = _get_header_ci(headers, "x-signature")
        x_request_id = _get_header_ci(headers, "x-request-id")
        data_id = _extract_data_id(query_params, payload)

        verified = verify_signature(
            secret=self.secret,
            x_signature=x_signature,
            x_request_id=x_request_id,
            data_id=data_id,
            max_age_seconds=self.max_age_seconds,
            now=now,
        )

        body = dict(payload) if payload is not None else {}
        event_id = str(body["id"]) if body.get("id") is not None else None
        event_type = str(body["type"]) if body.get("type") is not None else None
        action = str(body["action"]) if body.get("action") is not None else None
        user_id = str(body["user_id"]) if body.get("user_id") is not None else None
        api_version = str(body["api_version"]) if body.get("api_version") is not None else None
        live_mode = body["live_mode"] if isinstance(body.get("live_mode"), bool) else None

        idempotency_key = _build_idempotency_key(
            request_id=x_request_id,
            data_id=data_id,
            action=action,
            event_id=event_id,
            timestamp=verified.timestamp,
        )

        if self.store is not None:
            acquired = self.store.acquire(idempotency_key, self.idempotency_ttl_seconds)
            if not acquired:
                raise DuplicateWebhookError(idempotency_key)

        return WebhookEvent(
            idempotency_key=idempotency_key,
            data_id=data_id,
            request_id=x_request_id,
            timestamp=verified.timestamp,
            event_id=event_id,
            event_type=event_type,
            action=action,
            live_mode=live_mode,
            user_id=user_id,
            api_version=api_version,
            raw_payload=body,
        )

    def release(self, event: WebhookEvent) -> None:
        """Release an event's idempotency lock when downstream processing fails."""
        if self.store is not None:
            self.store.release(event.idempotency_key)
