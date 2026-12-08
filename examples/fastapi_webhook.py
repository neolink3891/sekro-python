"""A webhook endpoint in FastAPI: verify, decrypt the seller's reply, answer 200 quickly.

    pip install sekro fastapi uvicorn
    SEKRO_WEBHOOK_SECRET=whsec_… SEKRO_API_KEY=… SEKRO_BUSINESS_ID=… SEKRO_MESSAGING_KEY_FILE=… \\
        uvicorn fastapi_webhook:app --port 8000
"""

from __future__ import annotations

import logging
import os

from fastapi import FastAPI, HTTPException, Request
from shop import Shop, client_from_env

from sekro import MessageDecryptionError, WebhookError

app = FastAPI()
client = client_from_env()
shop = Shop()
log = logging.getLogger("shop.webhook")


@app.post("/sekro/webhook")
async def sekro_webhook(request: Request) -> dict[str, bool]:
    body = await request.body()  # the RAW body: the signature covers these exact bytes
    try:
        event = client.webhooks.parse(
            request.headers,
            body,
            os.environ["SEKRO_WEBHOOK_SECRET"],
            previous_secret=os.environ.get("SEKRO_WEBHOOK_PREVIOUS_SECRET"),  # during a secret rotation
        )
    except WebhookError:
        raise HTTPException(status_code=400, detail="invalid signature") from None
    except MessageDecryptionError as exc:
        # Authentic delivery, but the reply failed a check: acknowledge it (a retry won't help) and look into it.
        log.warning("Couldn't read reply %s: %s", exc.message_id, exc.reason)
        return {"ok": True}
    shop.handle(event)  # quick and idempotent; do slow work in a background job
    return {"ok": True}
