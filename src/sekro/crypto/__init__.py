"""The formats behind business messaging (``docs/MESSAGE_FORMAT.md``): the SKRE v2 envelope, pairwise keys, the
registration proof, the ``payload_type = 14`` bodies (text v1, template / button reply v2) and the template digest.
Most integrators never import this package directly."""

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
from .digest import send_digest, send_digest_key, send_digest_template
from .envelope import Recipient, SealedParts, SealRandomness, message_id_of
from .jcs import canonicalize, template_digest
from .pairwise import (
    PairwiseKeys,
    derive_pairwise,
    reduce_scalar,
    registration_proof_message,
    user_key_proof_message,
)
from .template import (
    KIND_BUTTON,
    KIND_TEMPLATE,
    KIND_TEXT,
    ButtonBody,
    TemplateBody,
    TemplateValue,
    decode_business_body,
    encode_button_body,
    encode_template_body,
    encode_template_section,
)

__all__ = [
    "DIRECTION_TO_BUSINESS",
    "DIRECTION_TO_USER",
    "ENVELOPE_MAX_BYTES",
    "KIND_BUTTON",
    "KIND_TEMPLATE",
    "KIND_TEXT",
    "MAX_TEXT_BYTES",
    "MAX_TEXT_CODE_POINTS",
    "PAYLOAD_TYPE",
    "Body",
    "ButtonBody",
    "OpenedMessage",
    "PairwiseKeys",
    "Recipient",
    "SealRandomness",
    "SealedParts",
    "TemplateBody",
    "TemplateValue",
    "canonicalize",
    "check_text",
    "decode_body",
    "decode_business_body",
    "derive_pairwise",
    "encode_body",
    "encode_button_body",
    "encode_template_body",
    "encode_template_section",
    "message_id_of",
    "open_business_message",
    "reduce_scalar",
    "registration_proof_message",
    "seal_business_message",
    "send_digest",
    "send_digest_key",
    "send_digest_template",
    "template_digest",
    "text_rule_violation",
    "user_key_proof_message",
]
