"""Tell a customer their order is ready, with an approved template (end-to-end encrypted).

The template "order_ready" was created in the Business Suite (Messaging › Templates) and approved by Sekro. Sekro sees
which approved template was used, never the details inside it: the values below are sealed for the customer's phone.

    SEKRO_API_KEY=sbk_live_… SEKRO_BUSINESS_ID=biz_… SEKRO_MESSAGING_KEY_FILE=messaging-key.pem \\
        python examples/send_template.py cr_…
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone

from shop import Order, client_from_env

from sekro import (
    Amount,
    NoConsent,
    RecipientAppOutdated,
    SekroError,
    TemplateNotFound,
    TemplateNotSendable,
    TemplateValueError,
)


def main(customer_ref: str) -> int:
    order = Order(number="A1042", seller_ref=customer_ref, items=2)
    values = {
        "customer": "Ana",
        "order": order.number,
        "total": Amount("24.50", "EUR"),
        "ready_at": datetime(2026, 12, 20, 17, 0, tzinfo=timezone.utc),
        "track": order.number,  # completes the "Track order" button: https://shop.example.com/orders/A1042
    }
    with client_from_env() as client:
        try:
            template = client.templates.get("order_ready")  # the current approved version, digest checked
            print(template.render(values))  # what the customer will read (English; their app picks the language)
            sent = client.messages.send_template(
                order.seller_ref,
                template,
                values,
                client_message_id=f"ready-{order.number}",  # a retry of this script can't notify twice
                fallback="text",  # no Sekro app that shows templates yet: send the same words as plain text
            )
        except TemplateValueError as exc:
            print(f"Value {exc.name!r} refused ({exc.reason}); nothing was sent.")
            return 1
        except TemplateNotFound:
            print("No approved template named order_ready.")
            return 1
        except TemplateNotSendable as exc:
            print(f"The template can't be sent ({exc.reason}).")
            return 1
        except NoConsent:
            print("The customer's consent ended (revoked or expired): ask them to verify again.")
            return 1
        except RecipientAppOutdated:
            print("The customer needs to update the Sekro app before they can receive messages.")
            return 1
        except SekroError as exc:
            print(f"Couldn't send: {exc}")
            return 1
    order.status, order.envelope_id = "ready", sent.envelope_id  # button taps name it in in_reply_to
    how = "as plain text" if sent.fallback_used else f"with template v{sent.template_version}"
    print(f"Sent {sent.message_id} {how}.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: send_template.py CUSTOMER_REF")
        raise SystemExit(2)
    raise SystemExit(main(sys.argv[1]))
