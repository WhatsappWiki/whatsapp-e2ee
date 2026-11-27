"""KeepInChatMessage as produced by Android's FMessageKeepInChatProtobuf."""

from dataclasses import dataclass

from google.protobuf.message import DecodeError
from protocol_tree_node import JID, Node

from whatsapp_e2ee import content, payload
from whatsapp_e2ee.stanza import parse_jid

KEEP_FOR_ALL = 1
UNDO_KEEP_FOR_ALL = 2
_MAX_BYTES = 4096


@dataclass(frozen=True)
class KeepInChatChange:
    target: content.ContentKey
    keep: bool
    timestamp_ms: int
    metadata: content.MessageMetadata | None = None


def _base_address(value, domains):
    if not isinstance(value, str):
        raise ValueError("A base JID is required in the keep target")
    address = parse_jid(value)
    if address.server not in domains or address.device or not address.user or str(address) != value:
        raise ValueError("Invalid keep target JID")
    return address


def encode_keep_in_chat(change: KeepInChatChange) -> bytes:
    if not isinstance(change, KeepInChatChange):
        raise TypeError("Expected a KeepInChatChange")
    key = change.target
    if not isinstance(key, content.ContentKey):
        raise TypeError("Expected a keep target ContentKey")
    if type(change.keep) is not bool or type(key.from_me) is not bool:
        raise ValueError("Keep state and key direction must be explicit")
    if (not isinstance(key.id, str) or not 0 < len(key.id) <= 256
            or not key.id.isascii() or not key.id.isprintable()):
        raise ValueError("Invalid keep target message ID")
    if type(change.timestamp_ms) is not int or not 0 < change.timestamp_ms < 1 << 63:
        raise ValueError("Expected a positive keep sender timestamp in milliseconds")

    message = payload.Message()
    keep = message.keep_in_chat_message
    keep.key.remote_jid = str(_base_address(key.remote_jid, ("g.us", "lid", "s.whatsapp.net")))
    keep.key.from_me = key.from_me
    keep.key.id = key.id
    if key.participant is not None:
        keep.key.participant = str(_base_address(key.participant, ("lid", "s.whatsapp.net")))
    keep.keep_type = KEEP_FOR_ALL if change.keep else UNDO_KEEP_FOR_ALL
    keep.timestamp_ms = change.timestamp_ms
    raw = message.SerializeToString()
    if change.metadata is not None:
        raw = content.with_metadata(raw, change.metadata)
    if len(raw) > _MAX_BYTES:
        raise ValueError("Keep protobuf exceeds the supported size")
    return raw


def decode_keep_in_chat(raw: bytes) -> KeepInChatChange:
    if not isinstance(raw, bytes) or not 0 < len(raw) <= _MAX_BYTES:
        raise ValueError("Invalid keep protobuf size")
    try:
        message = payload.parse(raw)
    except DecodeError as exc:
        raise ValueError("Malformed keep protobuf") from exc
    keep = message.keep_in_chat_message
    if keep.keep_type not in (KEEP_FOR_ALL, UNDO_KEEP_FOR_ALL) or not keep.HasField("key"):
        raise ValueError("Expected a supported keep operation")
    key = keep.key
    if not key.HasField("from_me"):
        raise ValueError("Keep target direction is missing")
    change = KeepInChatChange(
        content.ContentKey(
            remote_jid=key.remote_jid, from_me=key.from_me, id=key.id,
            participant=key.participant if key.HasField("participant") else None,
        ),
        keep.keep_type == KEEP_FOR_ALL,
        keep.timestamp_ms,
        content.decode(raw).metadata,
    )
    if encode_keep_in_chat(change) != raw:
        raise ValueError("Unsupported keep protobuf fields")
    return change


def direct_keep_options(keep, peer_recipient_pn, distribution_jids, *, tctoken=None):
    """Build stanza options for the observed direct keep add-on envelope."""
    if type(keep) is not bool:
        raise ValueError("Expected an explicit keep state")
    peer = _base_address(str(peer_recipient_pn), ("s.whatsapp.net",))
    extensions = ()
    if tctoken is not None:
        if not isinstance(tctoken, bytes) or not 0 < len(tctoken) <= _MAX_BYTES:
            raise ValueError("Invalid opaque keep trust token")
        extensions = (Node("tctoken", data=tctoken),)
    extensions += (Node("meta", {"content_type": "add_on"}),)
    attrs = {} if keep else {"edit": "7"}
    attrs["peer_recipient_pn"] = peer
    return {
        "attribute_order": ("to", "type", "id", *attrs),
        "direct_distribution_jids": distribution_jids,
        "enc_attributes": {"decrypt-fail": "hide"},
        "extensions": extensions,
        "extensions_before_participants": True,
        "extra_attributes": attrs,
    }


def group_keep_options(keep, phash, distribution_jids=None):
    """Build stanza options for the observed group keep add-on envelope."""
    if type(keep) is not bool:
        raise ValueError("Expected an explicit keep state")
    if not isinstance(phash, str) or not phash:
        raise ValueError("Expected the resolved group participant hash")
    attrs = {} if keep else {"edit": "7"}
    return {
        "addressing_mode": "lid",
        "attribute_order": ("to", "type", "id", "phash", "addressing_mode", *attrs),
        "enc_attributes": {"decrypt-fail": "hide"},
        "extensions": (Node("meta", {"content_type": "add_on"}),),
        "extensions_before_participants": True,
        "extra_attributes": attrs,
        "group_distribution_jids": distribution_jids,
        "phash": phash,
    }


def keep_delivery_receipt(id, sender):
    """The direct delivery receipt emitted by the original message author."""
    address = parse_jid(sender)
    _base_address(str(address), ("lid",))
    return Node("receipt", {"to": JID(address.user, "lid", flags=1), "id": id})


__all__ = [
    "KEEP_FOR_ALL", "UNDO_KEEP_FOR_ALL", "KeepInChatChange",
    "decode_keep_in_chat", "direct_keep_options", "encode_keep_in_chat", "group_keep_options",
    "keep_delivery_receipt",
]
