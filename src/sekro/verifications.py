"""``client.verifications``: ask a Sekro user to confirm their username, then check the code."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ._http import Retry, path_segment
from .types import VerificationRequest, VerificationResult

if TYPE_CHECKING:
    from .client import Client


class Verifications:
    def __init__(self, client: Client) -> None:
        self._client = client

    def create(self, username: str, purpose: str, reference: str | None = None) -> VerificationRequest:
        """``POST /v1/verifications``. Always the same answer, whether or not the username exists. Retried only on
        429 and on a connection error before the request was sent (a retry could notify the user twice)."""
        body: dict[str, Any] = {"username": username, "purpose": purpose}
        if reference is not None:
            body["reference"] = reference
        _, data = self._client._http.request(
            "POST", "/v1/verifications", route="/v1/verifications", retry=Retry.BEFORE_SEND, json_body=body
        )
        return VerificationRequest.from_api(data)

    def check(self, verification_id: str, code: str) -> VerificationResult:
        """``POST /v1/verifications/{id}/check``. A check counts against the 5 attempts, so it's never retried after
        the request was sent."""
        _, data = self._client._http.request(
            "POST",
            f"/v1/verifications/{path_segment(verification_id)}/check",
            route="/v1/verifications/{verification_id}/check",
            retry=Retry.BEFORE_SEND,
            json_body={"code": code},
        )
        return VerificationResult.from_api(data)
