"""The business's messaging keys (§2.1): a KA and a SIG P-256 key pair in one PEM file.

File layout: two PKCS#8 ``PRIVATE KEY`` blocks, key agreement first then signing, each preceded by a comment line
(``# sekro messaging key v1: key agreement`` / ``# sekro messaging key v1: signing``) that PEM readers skip.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ._http import Retry, path_segment
from .crypto._ec import CURVE, b64encode, is_p256, key_id, sign_raw, x963
from .crypto.pairwise import registration_proof_message
from .errors import ConfigurationError, MessagingKeyFileError
from .types import BusinessKeys, RecipientKey, RegisteredKey

if TYPE_CHECKING:
    from .client import Client

COMMENT_KA = "# sekro messaging key v1: key agreement"
COMMENT_SIG = "# sekro messaging key v1: signing"
_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", re.DOTALL)


class MessagingKey:
    """A business's private messaging keys. ``repr`` / ``str`` show only the key ids."""

    __slots__ = ("_ka", "_ka_x963", "_sig", "_sig_x963")

    def __init__(self, ka_private: ec.EllipticCurvePrivateKey, sig_private: ec.EllipticCurvePrivateKey) -> None:
        if not (is_p256(ka_private) and is_p256(sig_private)):
            raise MessagingKeyFileError("messaging keys are P-256 keys")
        self._ka = ka_private
        self._sig = sig_private
        self._ka_x963 = x963(ka_private.public_key())
        self._sig_x963 = x963(sig_private.public_key())
        if self._ka_x963 == self._sig_x963:
            raise MessagingKeyFileError("the key agreement and signing keys must differ")

    # ------------------------------------------------------------------ constructors

    @classmethod
    def generate(cls) -> MessagingKey:
        """New random keys, in memory (use :func:`generate` to write them to a file)."""
        return cls(ec.generate_private_key(CURVE), ec.generate_private_key(CURVE))

    @classmethod
    def from_pem(cls, data: str | bytes) -> MessagingKey:
        """The PEM file's contents. A one-line value with literal ``\\n`` sequences (as some secrets managers and
        ``.env`` files store it) is accepted too."""
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        if b"\n" not in raw and b"\\n" in raw:
            raw = raw.replace(b"\\r\\n", b"\n").replace(b"\\n", b"\n")
        blocks = list(_BLOCK.finditer(raw))
        kinds = [m.group(1).decode("ascii") for m in blocks]
        if any(k != "PRIVATE KEY" for k in kinds):
            raise MessagingKeyFileError(
                "expected unencrypted PKCS#8 'PRIVATE KEY' blocks only (found: " + ", ".join(sorted(set(kinds))) + ")"
            )
        if len(blocks) != 2:
            raise MessagingKeyFileError(f"expected 2 private keys (key agreement, then signing), found {len(blocks)}")
        keys: list[ec.EllipticCurvePrivateKey] = []
        for match in blocks:
            try:
                key = serialization.load_pem_private_key(match.group(0), password=None)
            except (ValueError, TypeError, IndexError):
                raise MessagingKeyFileError("a private key block couldn't be read") from None
            if not isinstance(key, ec.EllipticCurvePrivateKey) or not is_p256(key):
                raise MessagingKeyFileError("messaging keys are P-256 keys")
            keys.append(key)
        return cls(keys[0], keys[1])

    @classmethod
    def from_file(cls, path: str | os.PathLike[str]) -> MessagingKey:
        return cls.from_pem(Path(path).read_bytes())

    @classmethod
    def from_env(cls, name: str = "SEKRO_MESSAGING_KEY", environ: Mapping[str, str] | None = None) -> MessagingKey:
        """Reads the PEM from an environment variable (literal ``\\n`` sequences are accepted for one-line values)."""
        value = (os.environ if environ is None else environ).get(name)
        if not value:
            raise ConfigurationError(f"environment variable {name} is not set")
        return cls.from_pem(value)

    # ------------------------------------------------------------------ public parts

    @property
    def ka_public_x963(self) -> bytes:
        return self._ka_x963

    @property
    def sig_public_x963(self) -> bytes:
        return self._sig_x963

    @property
    def ka_public_key(self) -> str:
        """Base64 X9.63 (65 bytes)."""
        return b64encode(self._ka_x963)

    @property
    def sig_public_key(self) -> str:
        return b64encode(self._sig_x963)

    @property
    def ka_key_id(self) -> str:
        return key_id(self._ka_x963)

    @property
    def sig_key_id(self) -> str:
        return key_id(self._sig_x963)

    def registration_proof(self, business_id: str) -> str:
        """§2.1: ECDSA-P256-SHA256 by the SIG key over ``"sekro/v2/bizkey-register" ‖ u8(len) ‖ business_id ‖
        ka_x963 ‖ sig_x963``, raw ``r ‖ s``, base64."""
        return b64encode(sign_raw(self._sig, registration_proof_message(business_id, self._ka_x963, self._sig_x963)))

    def public_bundle(self, business_id: str) -> dict[str, str]:
        """``{ka_public_key, sig_public_key, proof}``: what ``POST /v1/messaging/keys`` and the portal accept. The
        proof binds the keys to ``business_id`` (``biz_…``, shown in the Business Suite)."""
        return {
            "ka_public_key": self.ka_public_key,
            "sig_public_key": self.sig_public_key,
            "proof": self.registration_proof(business_id),
        }

    # ------------------------------------------------------------------ private parts (SDK internal)

    @property
    def _ka_private(self) -> ec.EllipticCurvePrivateKey:
        return self._ka

    @property
    def _sig_private(self) -> ec.EllipticCurvePrivateKey:
        return self._sig

    def to_pem(self) -> bytes:
        """The private PEM file's contents. Keep it secret: never log it or commit it."""
        parts = []
        for comment, key in ((COMMENT_KA, self._ka), (COMMENT_SIG, self._sig)):
            pem = key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            parts.append(comment.encode("ascii") + b"\n" + pem)
        return b"".join(parts)

    # ------------------------------------------------------------------ dunder

    def __repr__(self) -> str:
        return f"MessagingKey(ka_key_id={self.ka_key_id!r}, sig_key_id={self.sig_key_id!r})"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MessagingKey):
            return NotImplemented
        return self._ka_x963 == other._ka_x963 and self._sig_x963 == other._sig_x963

    def __hash__(self) -> int:
        return hash((self._ka_x963, self._sig_x963))

    def __reduce__(self) -> Any:
        raise TypeError("MessagingKey can't be pickled (it holds private keys)")


def generate(path: str | os.PathLike[str]) -> MessagingKey:
    """Generates a messaging key and writes the private PEM to ``path`` with mode 0600. Refuses to overwrite: the file
    is created with ``O_CREAT | O_EXCL`` (raises ``FileExistsError`` if it exists)."""
    key = MessagingKey.generate()
    data = key.to_pem()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(os.fspath(path), flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(os.fspath(path))
        except OSError:
            pass
        raise
    os.close(fd)
    return key


class Keys:
    """``client.keys``: the business's messaging keys on Sekro (§4.1)."""

    def __init__(self, client: Client) -> None:
        self._client = client

    def get(self) -> BusinessKeys:
        """``GET /v1/messaging/keys``: the current key (or ``None``) and the retired ones."""
        _, data = self._client._http.request("GET", "/v1/messaging/keys", route="/v1/messaging/keys", retry=Retry.SAFE)
        keys = BusinessKeys.from_api(data)
        self._client._remember_business_keys(keys)
        return keys

    def _post(self, key: MessagingKey) -> RegisteredKey:
        business_id = self._client._require_business_id()
        _, data = self._client._http.request(
            "POST",
            "/v1/messaging/keys",
            route="/v1/messaging/keys",
            retry=Retry.SAFE,  # registering the same keys again is a no-op (200, unchanged)
            json_body=key.public_bundle(business_id),
        )
        return RegisteredKey.from_api(data)

    def register(self) -> RegisteredKey:
        """Registers the client's messaging key (201 new, 200 when it's already the current one)."""
        key = self._client._require_messaging_key()
        registered = self._post(key)
        self._client._set_current_business_key(registered)
        return registered

    def rotate(self, new_key: MessagingKey) -> RegisteredKey:
        """Registers ``new_key`` as the current key (``key_version + 1``). The client switches to it and keeps the old
        one in ``previous_keys`` (to open replies sealed just before the rotation)."""
        if not isinstance(new_key, MessagingKey):
            raise TypeError("new_key must be a MessagingKey")
        registered = self._post(new_key)
        self._client._switch_key(new_key, registered)
        return registered

    def recipient(self, customer_ref: str) -> RecipientKey:
        """``GET /v1/customers/{customer_ref}/messaging-key``: the user's pairwise public keys for this business,
        only while it may message them (raises ``NoConsent``, ``PurposeNotMessaging``, ``RecipientAppOutdated``)."""
        _, data = self._client._http.request(
            "GET",
            f"/v1/customers/{path_segment(customer_ref)}/messaging-key",
            route="/v1/customers/{customer_ref}/messaging-key",
            retry=Retry.SAFE,
        )
        return RecipientKey.from_api(data)
