"""Command-line utility to sign and verify Mercado Pago webhooks locally."""

from __future__ import annotations

import argparse
import json
import sys
import uuid

from .exceptions import WebhookError
from .signature import generate_signature_header, verify_signature


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mp-webhook-guard",
        description="Sign and verify Mercado Pago webhook HMAC-SHA256 signatures locally.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sign_cmd = sub.add_parser("sign", help="Generate a valid x-signature header and sample curl.")
    sign_cmd.add_argument("--secret", required=True, help="Mercado Pago webhook secret key.")
    sign_cmd.add_argument("--data-id", required=True, help="Resource ID (data.id query/body).")
    sign_cmd.add_argument(
        "--request-id",
        default=None,
        help="x-request-id header value (defaults to a random UUID).",
    )
    sign_cmd.add_argument("--ts", type=int, default=None, help="Optional Unix timestamp override.")
    sign_cmd.add_argument(
        "--url",
        default="http://localhost:8000/webhooks/mercadopago",
        help="Target endpoint URL for the generated curl snippet.",
    )

    verify_cmd = sub.add_parser("verify", help="Verify an x-signature header against a secret.")
    verify_cmd.add_argument("--secret", required=True, help="Mercado Pago webhook secret key.")
    verify_cmd.add_argument("--signature", required=True, help="x-signature header value.")
    verify_cmd.add_argument("--data-id", default=None, help="Resource ID (data.id).")
    verify_cmd.add_argument("--request-id", default=None, help="x-request-id header value.")
    verify_cmd.add_argument(
        "--max-age",
        type=int,
        default=None,
        help="Optional maximum timestamp skew in seconds.",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "sign":
        request_id = args.request_id or str(uuid.uuid4())
        header, manifest = generate_signature_header(
            secret=args.secret,
            data_id=args.data_id,
            request_id=request_id,
            ts=args.ts,
        )
        payload = json.dumps(
            {
                "action": "payment.updated",
                "type": "payment",
                "data": {"id": args.data_id},
            }
        )
        print(f"x-signature: {header}")
        print(f"x-request-id: {request_id}")
        print(f"manifest: {manifest}")
        print()
        print(
            f"curl -X POST '{args.url}?data.id={args.data_id}' \\\n"
            f"  -H 'Content-Type: application/json' \\\n"
            f"  -H 'x-signature: {header}' \\\n"
            f"  -H 'x-request-id: {request_id}' \\\n"
            f"  -d '{payload}'"
        )
        return 0

    if args.command == "verify":
        try:
            verified = verify_signature(
                secret=args.secret,
                x_signature=args.signature,
                x_request_id=args.request_id,
                data_id=args.data_id,
                max_age_seconds=args.max_age,
            )
        except WebhookError as exc:
            print(f"INVALID: {exc}", file=sys.stderr)
            return 1
        print(f"VALID (ts={verified.timestamp}, manifest='{verified.manifest}')")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
