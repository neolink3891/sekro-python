"""A webhook endpoint in FastAPI: verify, decrypt the seller's reply or a customer's button tap (ButtonPressed, from the
order_ready template of send_template.py), answer 200 quickly.

    pip install sekro fastapi uvicorn
    SEKRO_WEBHOOK_SECRET=skwh_… SEKRO_API_KEY=… SEKRO_BUSINESS_ID=… SEKRO_MESSAGING_KEY_FILE=… \\
        uvicorn fastapi_webhook:app --port 8000
"""

from __future__ import annotations

import logging
import os

from fastapi import FastAPI, HTTPException, Request
from shop import Shop, client_from_env

from sekro import ButtonPressed, MessageDecryptionError, WebhookError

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
    if isinstance(event, ButtonPressed) and event.template_id not in shop.template_ids:
        return {"ok": True}  # a button of a template this endpoint doesn't handle: acknowledge, nothing to do
    # MessageReceived, ButtonPressed (a quick reply under order_ready: Sekro knows a button was tapped, never which
    # one; button_id came from inside the envelope), ConsentRevoked, ...: quick and idempotent; slow work in a job.
    shop.handle(event)
    return {"ok": True}
