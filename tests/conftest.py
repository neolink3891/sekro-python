"""Shared fixtures: the vectors, test users (the apps' accounts) and a fake Business API on httpx.MockTransport."""

from __future__ import annotations

import base64
import json
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest

from sekro import Client, MessagingKey
from sekro.crypto import derive_pairwise, open_business_message, seal_business_message
from sekro.crypto._ec import b64encode, key_id_bytes, public_from_x963, verify_raw
from sekro.crypto.envelope import Recipient
from sekro.crypto.pairwise import registration_proof_message

VECTORS = Path(__file__).parent / "vectors"
API_KEY = "sbk_live_0123456789ab_" + "S" * 43
BUSINESS_ID = "biz_7Qm2xVd9KpL3wRt8"


def load(name: str) -> Any:
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


APPS = load("apps_records_v2.json")
ACCOUNTS: dict[str, Any] = APPS["accounts"]


def ref_of(user: str) -> str:
    return "cr_" + user.upper() + "x" * (43 - len(user))


@dataclass
class User:
    name: str
    business_id: str = BUSINESS_ID
    key_version: int = 0

    def __post_init__(self) -> None:
        if not self.key_version:
            self.key_version = ACCOUNTS[self.name]["key_version"]

    @property
    def keys(self) -> Any:
        return derive_pairwise(bytes.fromhex(ACCOUNTS[self.name]["ka_private"]), self.business_id, self.key_version)

    @property
    def ref(self) -> str:
        return ref_of(self.name)

    def key_json(self) -> dict[str, Any]:
        k = self.keys
        return {
            "key_version": self.key_version,
            "ka_public_key": b64encode(k.ka_public_x963),
            "sig_public_key": b64encode(k.sig_public_x963),
            "ka_key_id": k.ka_key_id,
            "sig_key_id": k.sig_key_id,
        }

    def sender_key(self) -> dict[str, Any]:
        k = self.keys
        return {
            "key_version": self.key_version,
            "sig_public_key": b64encode(k.sig_public_x963),
            "sig_key_id": k.sig_key_id,
        }

    def reply(
        self,
        business_key: MessagingKey,
        business_key_version: int,
        text: str,
        in_reply_to: bytes | None = None,
        *,
        business_id: str = BUSINESS_ID,
    ) -> bytes:
        k = self.keys
        return seal_business_message(
            direction=2,
            business_id=business_id,
            customer_ref=self.ref,
            text=text,
            in_reply_to=in_reply_to,
            sender_sig_private=k.sig_private,
            recipients=[
                Recipient(business_key.ka_public_x963, business_key_version),
                Recipient(k.ka_public_x963, self.key_version),
            ],
        ).envelope


def envelope_response(data: Any, status: int = 200, message: str = "ok") -> httpx.Response:
    return httpx.Response(status, json={"status": "success", "message": message, "data": data})


def error_response(
    status: int, code: str, message: str = "error", details: Any = None, headers: dict[str, str] | None = None
) -> httpx.Response:
    data: dict[str, Any] = {"error_code": code}
    if details is not None:
        data["details"] = details
    return httpx.Response(status, json={"status": "error", "message": message, "data": data}, headers=headers)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class FakeAPI:
    """The /v1 routes of §4 in memory. ``inject``: responses (or exceptions) returned before the real handler, per
    ``"METHOD /path-template"``; ``requests``: every request seen."""

    business_id: str = BUSINESS_ID
    users: dict[str, User] = field(default_factory=dict)  # by customer_ref
    keys: list[dict[str, Any]] = field(default_factory=list)
    messages: dict[str, dict[str, Any]] = field(default_factory=dict)
    idempotency: dict[str, tuple[str, str | None, str, dict[str, Any]]] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    inject: dict[str, list[Any]] = field(default_factory=dict)
    requests: list[httpx.Request] = field(default_factory=list)
    opened: list[Any] = field(default_factory=list)  # what users decrypted from sends
    consents: dict[str, bool] = field(default_factory=dict)

    def add_user(self, user: User) -> User:
        self.users[user.ref] = user
        self.consents[user.ref] = True
        return user

    def current(self) -> dict[str, Any] | None:
        return next((k for k in self.keys if k.get("retired_at") is None), None)

    def register(self, key: MessagingKey) -> dict[str, Any]:
        cur = self.current()
        if cur is not None:
            cur["retired_at"] = now_iso()
        record = {
            "key_version": (cur["key_version"] + 1) if cur else 1,
            "ka_public_key": key.ka_public_key,
            "sig_public_key": key.sig_public_key,
            "ka_key_id": key.ka_key_id,
            "sig_key_id": key.sig_key_id,
            "created_at": now_iso(),
            "retired_at": None,
        }
        self.keys.append(record)
        return record

    # --------------------------------------------------------------------------------- dispatch

    def route(self, request: httpx.Request) -> str:
        parts = request.url.path.strip("/").split("/")
        if parts[:2] == ["v1", "customers"] and len(parts) == 4:
            return f"{request.method} /v1/customers/{{ref}}/{parts[3]}"
        if parts[:2] == ["v1", "messages"] and len(parts) == 3 and parts[2] != "inbox":
            return f"{request.method} /v1/messages/{{id}}"
        if parts[:2] == ["v1", "verifications"] and len(parts) == 4:
            return f"{request.method} /v1/verifications/{{id}}/check"
        return f"{request.method} /{'/'.join(parts)}"

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert request.headers["Authorization"] == f"Bearer {API_KEY}"
        route = self.route(request)
        queue = self.inject.get(route)
        if queue:
            item = queue.pop(0)
            if isinstance(item, Exception):
                raise item
            if callable(item):
                return item(request)  # type: ignore[no-any-return]
            return item  # type: ignore[no-any-return]
        handler = getattr(
            self,
            "h_" + route.replace(" ", "_").replace("/", "_").replace("{", "").replace("}", "").replace("-", "_"),
            None,
        )
        if handler is None:
            return error_response(404, "not_found", "Not found")
        return handler(request)  # type: ignore[no-any-return]

    def body(self, request: httpx.Request) -> Any:
        return json.loads(request.content)

    # --------------------------------------------------------------------------------- routes

    def h_GET__v1_messaging_keys(self, request: httpx.Request) -> httpx.Response:
        cur = self.current()
        retired = [k for k in self.keys if k.get("retired_at") is not None][::-1]
        return envelope_response({"current": cur, "retired": retired})

    def h_POST__v1_messaging_keys(self, request: httpx.Request) -> httpx.Response:
        b = self.body(request)
        ka, sig = base64.b64decode(b["ka_public_key"]), base64.b64decode(b["sig_public_key"])
        msg = registration_proof_message(self.business_id, ka, sig)
        if not verify_raw(public_from_x963(sig), base64.b64decode(b["proof"]), msg):
            return error_response(422, "invalid_messaging_key", "Invalid messaging key")
        cur = self.current()
        if cur and cur["ka_public_key"] == b["ka_public_key"] and cur["sig_public_key"] == b["sig_public_key"]:
            return envelope_response(cur, 200)
        record = {
            "key_version": (cur["key_version"] + 1) if cur else 1,
            "ka_public_key": b["ka_public_key"],
            "sig_public_key": b["sig_public_key"],
            "ka_key_id": key_id_bytes(ka).hex(),
            "sig_key_id": key_id_bytes(sig).hex(),
            "created_at": now_iso(),
            "retired_at": None,
        }
        if cur:
            cur["retired_at"] = now_iso()
        self.keys.append(record)
        return envelope_response(record, 201)

    def h_GET__v1_customers_ref_messaging_key(self, request: httpx.Request) -> httpx.Response:
        ref = request.url.path.split("/")[3]
        user = self.users.get(ref)
        if user is None or not self.consents.get(ref):
            return error_response(403, "no_consent", "No active consent")
        return envelope_response(user.key_json())

    def h_GET__v1_customers_ref_consent(self, request: httpx.Request) -> httpx.Response:
        ref = request.url.path.split("/")[3]
        if ref in self.users and self.consents.get(ref):
            return envelope_response(
                {
                    "active": True,
                    "purpose": "business_owner_notifications",
                    "scope": "30_days",
                    "expires_at": "2027-01-07T12:00:00Z",
                }
            )
        return envelope_response({"active": False, "purpose": None, "scope": None, "expires_at": None})

    def h_POST__v1_messages(self, request: httpx.Request) -> httpx.Response:
        b = self.body(request)
        cur = self.current()
        if cur is None:
            return error_response(409, "messaging_key_missing", "No messaging key")
        envelope = base64.b64decode(b["envelope"])
        if envelope[:5] != b"SKRE\x02" or envelope[88] != 2 or len(envelope) > 8192:
            return error_response(422, "invalid_envelope", "Invalid envelope")
        if b["business_key_version"] != cur["key_version"]:
            return error_response(409, "business_key_changed", "Business key changed")
        cmid = b["client_message_id"]
        digest = b.get("content_digest")
        if cmid in self.idempotency:  # as the API (1.0.12): ref always; the digest when both have one, else envelope
            env_b64, seen_digest, seen_ref, answer = self.idempotency[cmid]
            reason: str | None
            if seen_ref != b["customer_ref"]:
                reason = "different_recipient"
            elif digest is not None and seen_digest is not None:
                reason = None if digest == seen_digest else "different_content"
            else:
                reason = None if env_b64 == b["envelope"] else "different_content"
            if reason is None:
                return envelope_response(answer, 200)
            return error_response(409, "idempotency_conflict", "Idempotency conflict", {"reason": reason})
        user = self.users.get(b["customer_ref"])
        if user is None or not self.consents.get(b["customer_ref"]):
            return error_response(403, "no_consent", "No active consent")
        if b["recipient_key_version"] != user.key_version:
            return error_response(409, "recipient_key_changed", "Recipient key changed")
        # The user's app opens it: proves the SDK sealed it right (pairwise key, signature, bindings).
        history = {
            key_id_bytes(base64.b64decode(k["sig_public_key"])): base64.b64decode(k["sig_public_key"])
            for k in self.keys
        }
        opened = open_business_message(
            envelope,
            ka_privates=[user.keys.ka_private],
            signer_keys=history,
            direction=1,
            business_id=self.business_id,
            customer_ref=user.ref,
        )
        self.opened.append(opened)
        message_id = "msg_" + uuid.uuid4().hex[:20]
        answer = {"message_id": message_id, "client_message_id": cmid, "created_at": now_iso(), "status": "accepted"}
        self.idempotency[cmid] = (b["envelope"], digest, b["customer_ref"], answer)
        self.messages[message_id] = {**answer, "customer_ref": user.ref, "delivered_at": None}
        return envelope_response(answer, 202, "Accepted")

    def h_GET__v1_messages_id(self, request: httpx.Request) -> httpx.Response:
        message_id = request.url.path.split("/")[3]
        m = self.messages.get(message_id)
        if m is None:
            return error_response(404, "message_not_found", "Not found")
        return envelope_response(
            {k: m[k] for k in ("message_id", "client_message_id", "customer_ref", "created_at", "delivered_at")}
        )

    def h_GET__v1_messages_inbox(self, request: httpx.Request) -> httpx.Response:
        after = request.url.params.get("after")
        limit = int(request.url.params.get("limit", "50"))
        events = self.events
        if after:
            ids = [e["id"] for e in events]
            events = events[ids.index(after) + 1 :] if after in ids else []
        page = events[:limit]
        return envelope_response({"events": page, "next_cursor": page[-1]["id"] if page else after})

    def h_POST__v1_verifications(self, request: httpx.Request) -> httpx.Response:
        return envelope_response(
            {"verification_id": "vf_" + "Q" * 32, "expires_at": "2026-12-05T12:10:00Z"}, 202, "Accepted"
        )

    def h_POST__v1_verifications_id_check(self, request: httpx.Request) -> httpx.Response:
        code = self.body(request)["code"]
        if code == "K7MQ2X":
            return envelope_response(
                {
                    "verified": True,
                    "customer_ref": ref_of("bob"),
                    "consent": {
                        "purpose": "business_owner_notifications",
                        "scope": "order",
                        "expires_at": "2026-12-06T12:04:00.123456Z",
                    },
                }
            )
        return envelope_response({"verified": False, "attempts_left": 4})


@pytest.fixture
def messaging_key() -> MessagingKey:
    return MessagingKey.generate()


@pytest.fixture
def fake() -> FakeAPI:
    api = FakeAPI()
    api.add_user(User("bob"))
    api.add_user(User("alice"))
    return api


@pytest.fixture
def sleeps() -> list[float]:
    return []


@pytest.fixture
def make_client(fake: FakeAPI, messaging_key: MessagingKey, sleeps: list[float]) -> Iterator[Callable[..., Client]]:
    clients: list[Client] = []

    def factory(**kwargs: Any) -> Client:
        kwargs.setdefault("messaging_private_key", messaging_key)
        kwargs.setdefault("business_id", BUSINESS_ID)
        client = Client(API_KEY, transport=httpx.MockTransport(fake), _sleep=sleeps.append, **kwargs)
        clients.append(client)
        return client

    yield factory
    for c in clients:
        c.close()


@pytest.fixture
def client(make_client: Callable[..., Client], fake: FakeAPI, messaging_key: MessagingKey) -> Client:
    fake.register(messaging_key)
    return make_client()
