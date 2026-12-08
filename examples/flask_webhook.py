"""A webhook endpoint in Flask: verify, decrypt the seller's reply, answer 200 quickly.

    pip install sekro flask
    SEKRO_WEBHOOK_SECRET=whsec_… SEKRO_API_KEY=… SEKRO_BUSINESS_ID=… SEKRO_MESSAGING_KEY_FILE=… \\
        flask --app flask_webhook run --port 8000
"""

from __future__ import annotations

import logging
import os

from flask import Flask, request
from shop import Shop, client_from_env

from sekro import MessageDecryptionError, WebhookError

app = Flask(__name__)
client = client_from_env()
shop = Shop()
log = logging.getLogger("shop.webhook")


@app.post("/sekro/webhook")
def sekro_webhook() -> tuple[dict[str, bool], int]:
    body = request.get_data(cache=False)  # the RAW body: don't use request.json before this
    try:
        event = client.webhooks.parse(
            request.headers,
            body,
            os.environ["SEKRO_WEBHOOK_SECRET"],
            previous_secret=os.environ.get("SEKRO_WEBHOOK_PREVIOUS_SECRET"),
        )
    except WebhookError:
        return {"ok": False}, 400
    except MessageDecryptionError as exc:
        log.warning("Couldn't read reply %s: %s", exc.message_id, exc.reason)
        return {"ok": True}, 200
    shop.handle(event)
    return {"ok": True}, 200
