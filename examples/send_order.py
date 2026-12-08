"""Notify a seller of a confirmed order, end-to-end encrypted.

The seller verified with the shop under a purpose that allows messaging, and the shop stored their customer_ref.

    SEKRO_API_KEY=sbk_live_… SEKRO_BUSINESS_ID=biz_… SEKRO_MESSAGING_KEY_FILE=messaging-key.pem \\
        python examples/send_order.py cr_…
"""

from __future__ import annotations

import sys

from shop import Order, client_from_env

from sekro import (
    MessagingNotEnabled,
    NoConsent,
    PurposeNotMessaging,
    RateLimited,
    RecipientAppOutdated,
    SekroError,
)


def main(seller_ref: str) -> int:
    order = Order(number="A1042", seller_ref=seller_ref, items=2)
    with client_from_env() as client:
        try:
            sent = client.messages.send(
                order.seller_ref,
                f"New order #{order.number} confirmed: {order.items} items, collect by 5 pm. Reply OK to accept.",
                client_message_id=f"order-{order.number}",  # a retry of this script can't notify twice
            )
        except NoConsent:
            print("The seller's consent ended (revoked or expired): ask them to verify again.")
            return 1
        except PurposeNotMessaging:
            print("This seller verified for a purpose that doesn't allow messages.")
            return 1
        except RecipientAppOutdated:
            print("The seller needs to update the Sekro app before they can receive messages.")
            return 1
        except MessagingNotEnabled:
            print("Messaging isn't enabled for this business yet.")
            return 1
        except RateLimited as exc:
            print(f"Too many messages; try again in {exc.retry_after or 60:.0f} s.")
            return 1
        except SekroError as exc:
            print(f"Couldn't send: {exc}")
            return 1
    order.status, order.envelope_id = "notified", sent.envelope_id
    print(f"Sent {sent.message_id} for order #{order.number}.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: send_order.py CUSTOMER_REF")
        raise SystemExit(2)
    raise SystemExit(main(sys.argv[1]))
