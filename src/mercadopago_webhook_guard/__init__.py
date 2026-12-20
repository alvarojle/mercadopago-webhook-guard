"""Public package interface for mercadopago-webhook-guard."""

from .exceptions import (
    DuplicateWebhookError,
    ExpiredTimestampError,
    InvalidSignatureError,
    MissingHeaderError,
    WebhookError,
)
from .guard import WebhookGuard
from .models import WebhookEvent
from .signature import (
    ParsedSignature,
    VerifiedSignature,
    build_manifest,
    generate_signature_header,
    parse_signature_header,
    sign_manifest,
    verify_signature,
)
from .stores import (
    IdempotencyStore,
    InMemoryIdempotencyStore,
    RedisIdempotencyStore,
    SQLiteIdempotencyStore,
)

__all__ = [
    "DuplicateWebhookError",
    "ExpiredTimestampError",
    "IdempotencyStore",
    "InMemoryIdempotencyStore",
    "InvalidSignatureError",
    "MissingHeaderError",
    "ParsedSignature",
    "RedisIdempotencyStore",
    "SQLiteIdempotencyStore",
    "VerifiedSignature",
    "WebhookError",
    "WebhookEvent",
    "WebhookGuard",
    "build_manifest",
    "generate_signature_header",
    "parse_signature_header",
    "sign_manifest",
    "verify_signature",
]

__version__ = "0.1.0"
