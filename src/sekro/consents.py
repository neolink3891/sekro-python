"""``client.consents``: whether the business may contact a customer now."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ._http import Retry, path_segment
from .types import ConsentStatus

if TYPE_CHECKING:
    from .client import Client


class Consents:
    def __init__(self, client: Client) -> None:
        self._client = client

    def get(self, customer_ref: str) -> ConsentStatus:
        """``GET /v1/customers/{customer_ref}/consent``: check it before every contact."""
        _, data = self._client._http.request(
            "GET",
            f"/v1/customers/{path_segment(customer_ref)}/consent",
            route="/v1/customers/{customer_ref}/consent",
            retry=Retry.SAFE,
        )
        return ConsentStatus.from_api(data)
