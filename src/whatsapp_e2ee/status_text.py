"""Codecs for the captured ordinary text Status and delete protobuf profiles."""

import hmac
from base64 import b64decode, b64encode
from dataclasses import dataclass

from google.protobuf.message import DecodeError

from whatsapp_e2ee.content import (
    PROTOCOL_REVOKE,
    ContentKey,
    MessageMetadata,
    Protocol,
    encode_protocol,
    with_metadata,
)
from whatsapp_e2ee.payload import Message, parse

_MAX_STATUS_BYTES = 1 << 20
_STATUS_JID = "status@broadcast"


@dataclass(frozen=True)
class StatusFeatureEligibilities:
    cannot_be_ranked: bool
    can_be_reshared: bool
    can_receive_multi_react: bool


@dataclass(frozen=True)
class StatusText:
    text: str
    text_argb: int
    background_argb: int
    font: int
    feature_eligibilities: StatusFeatureEligibilities
    poster_status_id: str
    message_secret: bytes
    reporting_uses_phone: bool = False


def _validate_id(id: str) -> None:
    if not isinstance(id, str) or not id or not id.isascii() or "\0" in id or len(id) > 1024:
        raise ValueError("Expected an explicit ASCII Status stanza ID")


def _parse_status_payload(raw: bytes) -> Message:
    if not isinstance(raw, bytes) or not raw or len(raw) > _MAX_STATUS_BYTES:
        raise ValueError("Expected a serialized Status payload within the local byte bound")
    try:
        return parse(raw)
    except DecodeError as exc:
        raise ValueError("Malformed Status protobuf") from exc


def derive_poster_status_id(*, id: str, thread_user_secret: bytes) -> str:
    """Derive the outgoing ordinary Status ID using the local account secret.

    The caller supplies its persistent account secret independently of the
    per-message secret. The from-me key uses the internal MeJid sentinel.
    """
    _validate_id(id)
    if not isinstance(thread_user_secret, bytes) or len(thread_user_secret) != 32:
        raise ValueError("The account thread user secret must contain 32 bytes")
    status_key = f"{_STATUS_JID}_{id}_1_status_me".encode("ascii")
    return b64encode(hmac.digest(thread_user_secret, status_key, "sha256")).decode("ascii")


def _validate_poster_id(poster_status_id: str) -> None:
    if not isinstance(poster_status_id, str) or len(poster_status_id) != 44:
        raise ValueError("Expected a 44-character Status poster ID")
    try:
        decoded = b64decode(poster_status_id, validate=True)
    except ValueError as exc:
        raise ValueError("Expected a standard Base64 Status poster ID") from exc
    if len(decoded) != 32 or b64encode(decoded).decode("ascii") != poster_status_id:
        raise ValueError("Expected a canonical Base64 encoding of a 32-byte Status poster ID")


def encode_status_text(
    text: str,
    *,
    text_argb: int,
    background_argb: int,
    font: int,
    feature_eligibilities: StatusFeatureEligibilities,
    poster_status_id: str | None,
    message_secret: bytes,
) -> bytes:
    """Build the ordinary text Status protobuf before SenderKey encryption."""
    if not isinstance(text, str) or not text or len(text) > _MAX_STATUS_BYTES:
        raise ValueError("Expected nonempty Status text within the local byte bound")
    for color in (text_argb, background_argb):
        if type(color) is not int or not 0 <= color <= 0xFFFFFFFF:
            raise ValueError("Status colors must be unsigned 32-bit ARGB values")
    if type(font) is not int or not 0 <= font <= 8:
        raise ValueError("Unknown Status text font")
    if not isinstance(feature_eligibilities, StatusFeatureEligibilities):
        raise ValueError("Expected explicit Status feature eligibilities")
    eligibility_flags = (
        feature_eligibilities.cannot_be_ranked,
        feature_eligibilities.can_be_reshared,
        feature_eligibilities.can_receive_multi_react,
    )
    if any(type(flag) is not bool for flag in eligibility_flags):
        raise ValueError("Status feature eligibilities must be boolean")
    if poster_status_id is not None:
        _validate_poster_id(poster_status_id)
    if not isinstance(message_secret, bytes) or len(message_secret) != 32:
        raise ValueError("The Status message secret must contain 32 bytes")

    message = Message()
    extended = message.extended_text_message
    extended.text = text
    extended.text_argb = text_argb
    extended.background_argb = background_argb
    extended.font = font
    extended.preview_type = 0
    extended.invite_link_group_type_v2 = 0
    if poster_status_id is not None:
        context = extended.context_info
        context.forwarding_score = 0
        context.feature_eligibilities.cannot_be_ranked = feature_eligibilities.cannot_be_ranked
        context.feature_eligibilities.can_be_reshared = feature_eligibilities.can_be_reshared
        context.feature_eligibilities.can_receive_multi_react = feature_eligibilities.can_receive_multi_react
        context.status_source_type = 4
        context.poster_status_id = poster_status_id
    message.message_context_info.message_secret = message_secret
    if message.ByteSize() > _MAX_STATUS_BYTES:
        raise ValueError("Serialized Status text exceeds the local byte bound")
    return message.SerializeToString()


def decode_status_text(raw: bytes, *, allow_web=False) -> StatusText:
    """Decode the exact ordinary Status profile, including scalar presence."""
    message = _parse_status_payload(raw)
    extended = message.extended_text_message
    context = extended.context_info
    feature = context.feature_eligibilities
    eligibility = StatusFeatureEligibilities(
        feature.cannot_be_ranked, feature.can_be_reshared, feature.can_receive_multi_react,
    )
    if allow_web and not extended.HasField("context_info"):
        fields = {field.name for field, _ in extended.ListFields()}
        metadata = message.message_context_info
        if (
            tuple(field.name for field, _ in message.ListFields()) != (
                "extended_text_message", "message_context_info",
            )
            or tuple(field.name for field, _ in metadata.ListFields()) != ("message_secret",)
            or len(metadata.message_secret) != 32
            or not {"text", "background_argb", "font"} <= fields
            or fields - {"text", "text_argb", "background_argb", "font", "preview_type", "invite_link_group_type_v2"}
            or not extended.text or not 0 <= extended.font <= 8
            or extended.preview_type != 0 or extended.invite_link_group_type_v2 != 0
        ):
            raise ValueError("Unsupported Web Status text protobuf profile")
        message.DiscardUnknownFields()
        if message.SerializeToString() != raw:
            raise ValueError("Unexpected Web Status text protobuf fields")
        text_argb = extended.text_argb if extended.HasField("text_argb") else 0xFFFFFFFF
        return StatusText(extended.text, text_argb, extended.background_argb, extended.font,
                          eligibility, "", metadata.message_secret)
    status = StatusText(
        extended.text, extended.text_argb, extended.background_argb, extended.font,
        eligibility, context.poster_status_id, message.message_context_info.message_secret,
    )
    canonical = encode_status_text(
        status.text,
        text_argb=status.text_argb,
        background_argb=status.background_argb,
        font=status.font,
        feature_eligibilities=status.feature_eligibilities,
        poster_status_id=status.poster_status_id,
        message_secret=status.message_secret,
    )
    if raw == canonical:
        return status

    # Android also delivers a compact text profile with display defaults
    # omitted and an explicit cannot_be_reacted_to flag.
    compact = parse(canonical)
    text = compact.extended_text_message
    text.ClearField("text_argb")
    text.ClearField("preview_type")
    text.ClearField("invite_link_group_type_v2")
    text.context_info.ClearField("forwarding_score")
    compact_feature = text.context_info.feature_eligibilities
    compact_feature.ClearField("cannot_be_ranked")
    compact_feature.cannot_be_reacted_to = False
    if raw == compact.SerializeToString():
        return StatusText(status.text, 0xFFFFFFFF, status.background_argb, status.font,
                          eligibility, status.poster_status_id, status.message_secret, reporting_uses_phone=True)
    raise ValueError("Unsupported Status text protobuf profile")


def encode_status_delete(*, id: str) -> bytes:
    """Build the Status revoke with the original ID and present empty metadata."""
    _validate_id(id)
    key = ContentKey(remote_jid=_STATUS_JID, from_me=True, id=id)
    revoke = encode_protocol(Protocol(key=key, type=PROTOCOL_REVOKE))
    return with_metadata(revoke, MessageMetadata())


def decode_status_delete(raw: bytes) -> str:
    """Return the original Status ID from the observed revoke profile."""
    id = _parse_status_payload(raw).protocol_message.key.id
    if not id or raw != encode_status_delete(id=id):
        raise ValueError("Unsupported Status delete protobuf profile")
    return id


__all__ = [
    "StatusFeatureEligibilities",
    "StatusText",
    "decode_status_delete",
    "decode_status_text",
    "derive_poster_status_id",
    "encode_status_delete",
    "encode_status_text",
]
