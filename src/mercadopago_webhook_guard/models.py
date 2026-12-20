"""Typed models for parsed Mercado Pago webhook events."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class WebhookEvent:
    """Normalized Mercado Pago webhook notification."""

    idempotency_key: str
    data_id: str | None
    request_id: str | None
    timestamp: int
    event_id: str | None = None
    event_type: str | None = None
    action: str | None = None
    live_mode: bool | None = None
    user_id: str | None = None
    api_version: str | None = None
    raw_payload: dict[str, Any] = field(default_factory=dict)
