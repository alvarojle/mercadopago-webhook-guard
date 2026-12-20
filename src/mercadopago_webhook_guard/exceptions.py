"""Custom exceptions raised during webhook verification and deduplication."""


class WebhookError(Exception):
    """Base error for all Mercado Pago webhook validation failures."""


class MissingHeaderError(WebhookError):
    """Raised when a required signature header is absent or empty."""


class InvalidSignatureError(WebhookError):
    """Raised when x-signature is malformed or fails HMAC-SHA256 verification."""


class ExpiredTimestampError(WebhookError):
    """Raised when the signature timestamp falls outside the allowed replay window."""


class DuplicateWebhookError(WebhookError):
    """Raised when a webhook with the same idempotency key has already been accepted."""

    def __init__(self, idempotency_key: str) -> None:
        self.idempotency_key = idempotency_key
        super().__init__(f"Duplicate webhook rejected for key: {idempotency_key}")
