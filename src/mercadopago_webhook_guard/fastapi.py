"""FastAPI dependency adapter for mercadopago-webhook-guard."""

from fastapi import HTTPException, Request, status

from .exceptions import (
    DuplicateWebhookError,
    ExpiredTimestampError,
    InvalidSignatureError,
    MissingHeaderError,
)
from .guard import WebhookGuard
from .models import WebhookEvent
from .stores import IdempotencyStore


class FastAPIWebhookGuard:
    """Callable FastAPI dependency that verifies Mercado Pago webhooks.

    Usage:
        mp_guard = FastAPIWebhookGuard(secret=os.environ["MP_WEBHOOK_SECRET"])

        @app.post("/webhooks/mercadopago")
        async def handle_webhook(event: WebhookEvent = Depends(mp_guard)):
            ...
    """

    def __init__(
        self,
        *,
        secret: str,
        store: IdempotencyStore | None = None,
        max_age_seconds: int | None = 300,
        idempotency_ttl_seconds: int = 86_400,
        duplicate_status_code: int = 409,
    ) -> None:
        self.guard = WebhookGuard(
            secret=secret,
            store=store,
            max_age_seconds=max_age_seconds,
            idempotency_ttl_seconds=idempotency_ttl_seconds,
        )
        self.duplicate_status_code = duplicate_status_code

    async def __call__(self, request: Request) -> WebhookEvent:
        try:
            raw_body = await request.body()
            payload = await request.json() if raw_body else {}
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid JSON payload in Mercado Pago webhook.",
            ) from exc

        if not isinstance(payload, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Expected JSON object payload in Mercado Pago webhook.",
            )

        try:
            return self.guard.verify_and_parse(
                headers=dict(request.headers),
                query_params=dict(request.query_params),
                payload=payload,
            )
        except (MissingHeaderError, InvalidSignatureError, ExpiredTimestampError) as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
            ) from exc
        except DuplicateWebhookError as exc:
            raise HTTPException(
                status_code=self.duplicate_status_code,
                detail=str(exc),
            ) from exc
