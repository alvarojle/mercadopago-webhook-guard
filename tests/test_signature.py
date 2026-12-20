"""Unit tests for Mercado Pago HMAC-SHA256 signature verification."""

import pytest

from mercadopago_webhook_guard import (
    ExpiredTimestampError,
    InvalidSignatureError,
    MissingHeaderError,
    build_manifest,
    generate_signature_header,
    parse_signature_header,
    verify_signature,
)


def test_build_manifest_normalizes_alphanumeric_id_and_skips_missing():
    assert (
        build_manifest(data_id="ABC123", request_id="req-99", ts=1704908010)
        == "id:abc123;request-id:req-99;ts:1704908010;"
    )
    assert build_manifest(data_id="987654", ts=1704908010) == "id:987654;ts:1704908010;"
    assert (
        build_manifest(request_id="only-req", ts=1704908010)
        == "request-id:only-req;ts:1704908010;"
    )


def test_parse_signature_header_valid_and_invalid():
    parsed = parse_signature_header("ts=1704908010, v1=ABCDEF1234")
    assert parsed.ts == "1704908010"
    assert parsed.v1 == "abcdef1234"

    with pytest.raises(MissingHeaderError):
        parse_signature_header("")

    with pytest.raises(InvalidSignatureError):
        parse_signature_header("ts=1704908010")

    with pytest.raises(InvalidSignatureError):
        parse_signature_header("ts=not-a-number,v1=deadbeef")


def test_generate_and_verify_signature_roundtrip():
    secret = "mp-test-secret-key"
    ts = 1_750_000_000
    header, manifest = generate_signature_header(
        secret=secret,
        data_id="PAY-42",
        request_id="req-uuid-1",
        ts=ts,
    )
    assert manifest == "id:pay-42;request-id:req-uuid-1;ts:1750000000;"

    verified = verify_signature(
        secret=secret,
        x_signature=header,
        x_request_id="req-uuid-1",
        data_id="PAY-42",
        max_age_seconds=300,
        now=ts + 120,
    )
    assert verified.timestamp == ts
    assert verified.manifest == manifest


def test_verify_signature_rejects_tampered_secret_or_id():
    ts = 1_750_000_000
    header, _ = generate_signature_header(
        secret="real-secret",
        data_id="12345",
        request_id="req-1",
        ts=ts,
    )
    with pytest.raises(InvalidSignatureError):
        verify_signature(
            secret="wrong-secret",
            x_signature=header,
            x_request_id="req-1",
            data_id="12345",
            now=ts,
        )

    with pytest.raises(InvalidSignatureError):
        verify_signature(
            secret="real-secret",
            x_signature=header,
            x_request_id="req-1",
            data_id="99999",
            now=ts,
        )


def test_verify_signature_rejects_replay_outside_window():
    ts = 1_750_000_000
    header, _ = generate_signature_header(
        secret="real-secret",
        data_id="12345",
        request_id="req-1",
        ts=ts,
    )
    with pytest.raises(ExpiredTimestampError):
        verify_signature(
            secret="real-secret",
            x_signature=header,
            x_request_id="req-1",
            data_id="12345",
            max_age_seconds=60,
            now=ts + 61,
        )
