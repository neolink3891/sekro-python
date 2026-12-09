"""The formats behind business messaging (``docs/MESSAGE_FORMAT.md``): the SKRE v2 envelope, pairwise keys, the
registration proof and the ``payload_type = 14`` body. Most integrators never import this package directly."""

from .body import (
    DIRECTION_TO_BUSINESS,
    DIRECTION_TO_USER,
    MAX_TEXT_BYTES,
    MAX_TEXT_CODE_POINTS,
    PAYLOAD_TYPE,
    Body,
    check_text,
    decode_body,
    encode_body,
    text_rule_violation,
)
from .business import ENVELOPE_MAX_BYTES, OpenedMessage, open_business_message, seal_business_message
from .digest import send_digest, send_digest_key
from .envelope import Recipient, SealedParts, SealRandomness, message_id_of
from .pairwise import (
    PairwiseKeys,
    derive_pairwise,
    reduce_scalar,
    registration_proof_message,
    user_key_proof_message,
)

__all__ = [
    "DIRECTION_TO_BUSINESS",
    "DIRECTION_TO_USER",
    "ENVELOPE_MAX_BYTES",
    "MAX_TEXT_BYTES",
    "MAX_TEXT_CODE_POINTS",
    "PAYLOAD_TYPE",
    "Body",
    "OpenedMessage",
    "PairwiseKeys",
    "Recipient",
    "SealRandomness",
    "SealedParts",
    "check_text",
    "decode_body",
    "derive_pairwise",
    "encode_body",
    "message_id_of",
    "open_business_message",
    "reduce_scalar",
    "registration_proof_message",
    "seal_business_message",
    "send_digest",
    "send_digest_key",
    "text_rule_violation",
    "user_key_proof_message",
]
