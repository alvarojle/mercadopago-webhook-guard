"""HMAC-SHA256 signature generation and verification for Mercado Pago webhooks."""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass

from .exceptions import ExpiredTimestampError, InvalidSignatureError, MissingHeaderError


@dataclass(frozen=True, slots=True)
class ParsedSignature:
    """Components parsed from Mercado Pago's x-signature header."""

    ts: str
    v1: str


@dataclass(frozen=True, slots=True)
class VerifiedSignature:
    """Result returned when a Mercado Pago signature passes cryptographic verification."""

    timestamp: int
    manifest: str
    signature: str


def parse_signature_header(header_value: str | None) -> ParsedSignature:
    """Parse an `x-signature` header of the form `ts=<unix>,v1=<hex>`."""
    if not header_value or not header_value.strip():
        raise MissingHeaderError("Missing x-signature header.")

    parts: dict[str, str] = {}
    for segment in header_value.split(","):
        segment = segment.strip()
        if not segment or "=" not in segment:
            continue
        key, value = segment.split("=", 1)
        parts[key.strip().lower()] = value.strip()

    ts = parts.get("ts")
    v1 = parts.get("v1")
    if not ts or not v1:
        raise InvalidSignatureError("Malformed x-signature header; expected 'ts' and 'v1' fields.")

    if not ts.isdigit():
        raise InvalidSignatureError("Signature timestamp 'ts' must be a numeric unix timestamp.")

    return ParsedSignature(ts=ts, v1=v1.lower())


def build_manifest(
    *,
    data_id: str | None = None,
    request_id: str | None = None,
    ts: str | int | None = None,
) -> str:
    """Build the canonical Mercado Pago signature manifest.

    According to Mercado Pago's webhook specification, only present parameters
    are included in order (`id`, `request-id`, `ts`), and alphanumeric `data.id`
    values are normalized to lowercase.
    """
    segments: list[str] = []
    if data_id is not None and str(data_id).strip() != "":
        segments.append(f"id:{str(data_id).strip().lower()};")
    if request_id is not None and str(request_id).strip() != "":
        segments.append(f"request-id:{str(request_id).strip()};")
    if ts is not None and str(ts).strip() != "":
        segments.append(f"ts:{str(ts).strip()};")
    return "".join(segments)


def sign_manifest(secret: str, manifest: str) -> str:
    """Compute the lowercase hex HMAC-SHA256 digest for a manifest."""
    if not secret:
        raise ValueError("Webhook secret must be a non-empty string.")
    return hmac.new(
        secret.encode("utf-8"),
        manifest.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def generate_signature_header(
    *,
    secret: str,
    data_id: str | None = None,
    request_id: str | None = None,
    ts: int | None = None,
) -> tuple[str, str]:
    """Generate a valid `(x_signature_header, manifest)` pair for local testing."""
    timestamp = int(time.time()) if ts is None else int(ts)
    manifest = build_manifest(data_id=data_id, request_id=request_id, ts=timestamp)
    digest = sign_manifest(secret, manifest)
    return f"ts={timestamp},v1={digest}", manifest


def verify_signature(
    *,
    secret: str,
    x_signature: str | None,
    x_request_id: str | None = None,
    data_id: str | None = None,
    max_age_seconds: int | None = 300,
    now: int | None = None,
) -> VerifiedSignature:
    """Verify Mercado Pago's `x-signature` header using constant-time comparison.

    Raises:
        MissingHeaderError: If `x_signature` is missing.
        InvalidSignatureError: If header format or HMAC digest is invalid.
        ExpiredTimestampError: If `max_age_seconds` is set and timestamp is outside the window.
    """
    parsed = parse_signature_header(x_signature)
    ts_int = int(parsed.ts)

    if max_age_seconds is not None:
        current_ts = int(time.time()) if now is None else int(now)
        if abs(current_ts - ts_int) > max_age_seconds:
            raise ExpiredTimestampError(
                f"Webhook timestamp {ts_int} exceeds allowed skew of {max_age_seconds}s."
            )

    manifest = build_manifest(data_id=data_id, request_id=x_request_id, ts=parsed.ts)
    expected = sign_manifest(secret, manifest)

    if not hmac.compare_digest(expected, parsed.v1):
        raise InvalidSignatureError("Webhook HMAC-SHA256 signature verification failed.")

    return VerifiedSignature(timestamp=ts_int, manifest=manifest, signature=expected)
