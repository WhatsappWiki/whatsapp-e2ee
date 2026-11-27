"""Protobuf codec for a direct chat timer set from the chat settings."""

import hmac
from dataclasses import dataclass, replace

from google.protobuf.message import DecodeError
from protocol_tree_node import JID, Node
from protocol_tree_node.layout import TokenLayout

from whatsapp_e2ee import content, payload
from whatsapp_e2ee.reporting import derive_reporting_key
from whatsapp_e2ee.stanza import parse_jid

DIRECT_TIMER_TYPE = 3
DURATIONS = frozenset((0, 86_400, 604_800, 7_776_000))


@dataclass(frozen=True)
class DirectTimerChange:
    remote_jid: str
    duration_seconds: int
    metadata: content.MessageMetadata | None = None


def timer_duration(value: int) -> int:
    if type(value) is not int or value not in DURATIONS:
        raise ValueError("Timer must be off, 24 hours, 7 days, or 90 days")
    return value


def encode_direct_timer(change: DirectTimerChange) -> bytes:
    if not isinstance(change, DirectTimerChange):
        raise TypeError("Expected a DirectTimerChange")
    remote = parse_jid(change.remote_jid)
    if remote.server not in ("s.whatsapp.net", "lid") or remote.device or not remote.user:
        raise ValueError("Expected a direct timer destination")
    duration = timer_duration(change.duration_seconds)
    message = payload.Message()
    protocol = message.protocol_message
    protocol.key.remote_jid = str(remote)
    protocol.key.from_me = True
    protocol.type = DIRECT_TIMER_TYPE
    protocol.ephemeral_expiration = duration
    protocol.disappearing_mode.trigger = 1 if duration else 0  # CHAT_SETTING or UNKNOWN
    if duration:
        protocol.disappearing_mode.initiated_by_me = True
    raw = message.SerializeToString()
    return content.with_metadata(raw, change.metadata) if change.metadata is not None else raw


def decode_direct_timer(raw: bytes) -> DirectTimerChange:
    if not isinstance(raw, bytes) or not 0 < len(raw) <= 512:
        raise ValueError("Invalid direct timer protobuf size")
    try:
        message = payload.parse(raw)
    except DecodeError as exc:
        raise ValueError("Malformed direct timer protobuf") from exc
    protocol = message.protocol_message
    if protocol.type != DIRECT_TIMER_TYPE:
        raise ValueError("Expected a direct timer change protocol message")
    decoded = content.decode(raw)
    change = DirectTimerChange(
        protocol.key.remote_jid,
        protocol.ephemeral_expiration,
        decoded.metadata,
    )
    if encode_direct_timer(change) != raw:
        raise ValueError("Unsupported direct timer protobuf fields")
    return change


def direct_timer_reporting_token_v2(raw: bytes, *, id: str, actor_lid: str, peer_lid: str) -> bytes:
    change = decode_direct_timer(raw)
    if change.remote_jid != peer_lid or any(parse_jid(v).server != "lid" for v in (actor_lid, peer_lid)):
        raise ValueError("Reporting requires the timer's explicit LID identities")
    secret = change.metadata.message_secret if change.metadata is not None else None
    key = derive_reporting_key(secret, id, actor_lid, peer_lid)
    normalized = payload.Message()
    normalized.protocol_message.key.remote_jid = change.remote_jid
    normalized.protocol_message.key.from_me = True
    normalized.protocol_message.type = DIRECT_TIMER_TYPE
    return hmac.digest(key, normalized.SerializeToString(), "sha256")[:16]


def encode_direct_lid_ack(codec, source, id, timestamp_seconds, *, edit=None):
    """Encode the LID message ACK with the observed primary F7 and literal t."""
    address = parse_jid(source)
    if address.server != "lid" or address.device or not address.user:
        raise ValueError("Expected a primary ACK LID")
    attrs = {"from": JID(address.user, "lid", flags=1), "class": "message"}
    if edit is not None:
        if edit not in ("2", "7"):
            raise ValueError("Unsupported direct LID ACK edit value")
        attrs["edit"] = edit
    attrs.update(id=id, t=str(timestamp_seconds))
    ack = Node("ack", attrs)
    typed = codec.read(codec.write(ack), preserve_wire=True)
    layout = typed._wire_layout
    attributes = (*layout.attrs[:-1], (layout.attrs[-1][0], TokenLayout(252)))
    return codec.write(replace(typed, _wire_layout=replace(layout, attrs=attributes)), preserve_wire=True)


__all__ = [
    "DIRECT_TIMER_TYPE", "DURATIONS", "DirectTimerChange", "decode_direct_timer",
    "direct_timer_reporting_token_v2", "encode_direct_lid_ack", "encode_direct_timer", "timer_duration",
]
