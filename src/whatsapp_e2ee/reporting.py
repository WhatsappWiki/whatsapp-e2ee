"""Reporting v2 for direct text and media, group updates, and Status.

Identity, version selection, message eligibility and authorization belong to the
caller. This module does not resolve account aliases, select a route, obtain a
secret from storage, or build an outer stanza. The token helper requires the
current serialized Message's unique metadata35.secret3 (32 bytes).

Direct text accepts root1/6/35, ExtendedText1/10/17/29 and Context21/22/67.
Direct ordinary JPEG accepts root3/35 and retains image MIME, caption, media
key, direct path and forwarding markers in the reporting content.
The group poll profile accepts root35 with poll creation root49 or root64. The group event edit profile accepts
the root12/35 plaintext used inside the encrypted update. The Status text
profile retains the text and its forwarding score. Each profile rejects
unknown fields and requires metadata3 for tokens.
"""

import hmac
import re
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_MAX_SERIALIZED_BYTES = 1 << 20
_MAX_FIELDS = 10_000
_MAX_ID_BYTES = 1_024
_MAX_JID_BYTES = 256
_BASE_JID = re.compile(r"[0-9]+@(?:s\.whatsapp\.net|lid)\Z", re.ASCII)
_BASE_LID = re.compile(r"[0-9]+@lid\Z", re.ASCII)
_GROUP_JID = re.compile(r"[0-9]+@g\.us\Z", re.ASCII)
_REPORT_LABEL = b"Report Token"

# A small closed input profile, not the full native graph. A scalar's value is
# intentionally left as its wire fragment; business value validation is separate.
_TEXT_SHAPES = {
    (): {1: (2, "keep"), 6: (2, "nested"), 35: (2, "metadata_with_adv")},
    (6,): {1: (2, "keep"), 10: (0, "drop"), 17: (2, "nested"), 29: (0, "drop")},
    (6, 17): {21: (0, "keep"), 22: (0, "keep"), 25: (0, "drop"), 26: (0, "drop"),
              32: (2, "drop"), 67: (0, "drop")},
}
_TEXT_REPLY_SHAPES = {
    **_TEXT_SHAPES,
    (6, 17): {**_TEXT_SHAPES[(6, 17)], 1: (2, "drop"), 2: (2, "drop"),
              3: (2, "drop"), 71: (0, "drop")},
}
_POLL_OPTION_SHAPE = {1: (2, "keep"), 2: (2, "keep")}
_GROUP_POLL_SHAPES = {
    field: {
        (): {35: (2, "metadata"), field: (2, "nested")},
        (field,): {2: (2, "keep"), 3: (2, "nested"), 4: (0, "drop"),
                   5: (2, "nested"), 6: (0, "drop"), 7: (0, "drop"), 8: (2, "nested")},
        (field, 3): _POLL_OPTION_SHAPE,
        (field, 5): {21: (0, "keep"), 22: (0, "keep")},
        (field, 8): _POLL_OPTION_SHAPE,
    }
    for field in (49, 64)
}
_GROUP_EVENT_EDIT_SHAPES = {
    (): {12: (2, "nested"), 35: (2, "metadata")},
    (12,): {1: (2, "keep"), 2: (0, "keep"), 14: (2, "nested"), 15: (0, "keep")},
    (12, 14): {75: (2, "drop")},
}
_POLL_EDIT_SHAPES = {
    (): {12: (2, "nested")},
    (12,): _GROUP_EVENT_EDIT_SHAPES[(12,)],
    (12, 14): {64: (2, "nested")},
    (12, 14, 64): _GROUP_POLL_SHAPES[64][(64,)],
    (12, 14, 64, 3): _POLL_OPTION_SHAPE,
}
_STATUS_TEXT_SHAPES = {
    (): {6: (2, "nested"), 35: (2, "metadata")},
    (6,): {1: (2, "keep"), 7: (5, "drop"), 8: (5, "drop"), 9: (0, "drop"),
           10: (0, "drop"), 17: (2, "nested"), 29: (0, "drop")},
    (6, 17): {21: (0, "keep"), 49: (2, "drop"), 64: (0, "drop"), 79: (2, "drop")},
}
_STATUS_MEDIA_CONTEXT = {
    21: (0, "keep"), 22: (0, "keep"), 49: (2, "drop"), 59: (0, "drop"),
    64: (0, "drop"), 67: (0, "drop"), 74: (2, "drop"), 79: (2, "drop"),
}
_STATUS_IMAGE_SHAPES = {
    (): {3: (2, "nested"), 35: (2, "metadata")},
    (3,): {
        1: (2, "drop"), 2: (2, "keep"), 3: (2, "keep"), 4: (2, "drop"), 5: (0, "drop"),
        6: (0, "drop"), 7: (0, "drop"), 8: (2, "keep"), 9: (2, "drop"), 11: (2, "keep"),
        12: (0, "drop"), 16: (2, "drop"), 17: (2, "nested"), 18: (2, "drop"),
        19: (0, "drop"), 21: (2, "drop"), 22: (0, "drop"), 23: (2, "drop"),
        24: (2, "drop"), 25: (0, "keep"), 26: (2, "drop"), 27: (2, "drop"),
        28: (2, "drop"), 31: (0, "drop"),
    },
    (3, 17): _STATUS_MEDIA_CONTEXT,
}
_STATUS_VIDEO_SHAPES = {
    (): {9: (2, "nested"), 35: (2, "metadata")},
    (9,): {
        1: (2, "drop"), 2: (2, "keep"), 3: (2, "drop"), 4: (0, "drop"), 5: (0, "drop"),
        6: (2, "keep"), 7: (2, "keep"), 8: (0, "drop"), 9: (0, "drop"), 10: (0, "drop"),
        11: (2, "drop"), 13: (2, "keep"), 14: (0, "drop"), 16: (2, "drop"),
        17: (2, "nested"), 18: (2, "drop"), 20: (0, "keep"), 21: (2, "drop"),
        22: (2, "drop"), 23: (2, "drop"), 28: (0, "drop"), 31: (0, "drop"),
    },
    (9, 17): _STATUS_MEDIA_CONTEXT,
}
_VIEW_ONCE_CONTEXT_SHAPE = {25: (0, "drop"), 26: (0, "drop"), 32: (2, "drop"), 59: (0, "drop"),
                            74: (2, "drop")}
_DIRECT_IMAGE_SHAPES = {
    (): {3: (2, "nested"), 35: (2, "metadata_with_adv")},
    (3,): {
        number: _STATUS_IMAGE_SHAPES[(3,)][number]
        for number in (1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 16, 17, 21, 22, 23, 31)
    },
    (3, 17): {
        **_VIEW_ONCE_CONTEXT_SHAPE,
        21: (0, "keep"), 22: (0, "keep"), 64: (0, "drop"), 67: (0, "drop"),
    },
}
_VIEW_ONCE_IMAGE_SHAPES = {
    (): {3: (2, "nested"), 35: (2, "metadata_with_adv")},
    (3,): {
        number: _STATUS_IMAGE_SHAPES[(3,)][number]
        for number in (1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 17, 21, 22, 23, 25)
    },
    (3, 17): _VIEW_ONCE_CONTEXT_SHAPE,
}
_VIEW_ONCE_VIDEO_SHAPES = {
    (): {9: (2, "nested"), 35: (2, "metadata_with_adv")},
    (9,): {
        number: _STATUS_VIDEO_SHAPES[(9,)][number]
        for number in (1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 13, 14, 17, 20, 28)
    },
    (9, 17): _VIEW_ONCE_CONTEXT_SHAPE,
}
_VIEW_ONCE_VOICE_SHAPES = {
    (): {8: (2, "nested"), 35: (2, "metadata_with_adv")},
    (8,): {
        1: (2, "drop"), 2: (2, "keep"), 3: (2, "drop"), 4: (0, "drop"), 5: (0, "drop"),
        6: (0, "drop"), 7: (2, "keep"), 8: (2, "drop"), 9: (2, "keep"), 10: (0, "drop"),
        17: (2, "nested"), 19: (2, "drop"), 21: (0, "keep"),
    },
    (8, 17): {25: (0, "drop"), 26: (0, "drop"), 32: (2, "drop"), 74: (2, "drop")},
}
_VIEW_ONCE_SHAPES = {
    3: (_VIEW_ONCE_IMAGE_SHAPES, 25), 8: (_VIEW_ONCE_VOICE_SHAPES, 21), 9: (_VIEW_ONCE_VIDEO_SHAPES, 20),
}


class ReportingUnsupported(ValueError):
    """Input is malformed or outside this component's explicit support profile."""


def _ascii(value: str, label: str, limit: int) -> bytes:
    if not isinstance(value, str) or not value or "\0" in value:
        raise ReportingUnsupported(f"Explicit {label} is required")
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ReportingUnsupported(f"{label} must use the supported ASCII profile") from exc
    if len(encoded) > limit:
        raise ReportingUnsupported(f"{label} exceeds the local resource bound")
    return encoded


def _base_jid(value: str) -> bytes:
    encoded = _ascii(value, "base user JID", _MAX_JID_BYTES)
    if _BASE_JID.fullmatch(value) is None:
        raise ReportingUnsupported("An explicit base PN or LID JID is required")
    return encoded


def _derive_key(secret32: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"", info=info).derive(secret32)


def derive_reporting_key(
    secret32: bytes, id: str, actor_base_jid: str, chat_base_jid: str
) -> bytes:
    """Derive 32 bytes from explicit current secret, ID, actor and chat.

    The inputs are used in exactly this order. PN/LID selection is never inferred
    from the outer destination, current account, or a content author's identity.
    This API intentionally does not impose the experiment's chosen 32-hex ID.
    """
    if not isinstance(secret32, bytes) or len(secret32) != 32:
        raise ReportingUnsupported("The current message secret must contain 32 bytes")
    info = (
        _ascii(id, "message ID", _MAX_ID_BYTES)
        + _base_jid(actor_base_jid)
        + _base_jid(chat_base_jid)
        + _REPORT_LABEL
    )
    return _derive_key(secret32, info)


@dataclass(frozen=True)
class _Field:
    number: int
    wire: int
    raw: bytes
    body: bytes | None


@dataclass
class _Budget:
    remaining: int = _MAX_FIELDS


def _integer(raw: bytes, offset: int, bits: int) -> tuple[int, int]:
    value = 0
    for count in range((bits + 6) // 7):
        if offset >= len(raw):
            raise ReportingUnsupported("Truncated protobuf varint")
        byte = raw[offset]
        offset += 1
        value |= (byte & 127) << (count * 7)
        if byte < 128:
            if value >= 1 << bits:
                break
            return value, offset
    raise ReportingUnsupported("Protobuf varint exceeds the local bound")


def _fields(raw: bytes, budget: _Budget) -> list[_Field]:
    result = []
    offset = 0
    while offset < len(raw):
        budget.remaining -= 1
        if budget.remaining < 0:
            raise ReportingUnsupported("Serialized field count exceeds the local bound")
        start = offset
        key, offset = _integer(raw, offset, 32)
        number, wire = key >> 3, key & 7
        if not 1 <= number <= 0x1FFFFFFF:
            raise ReportingUnsupported("Invalid protobuf field number")
        body = None
        if wire == 0:
            _, offset = _integer(raw, offset, 64)
        elif wire in (1, 5):
            offset += 8 if wire == 1 else 4
        elif wire == 2:
            length, offset = _integer(raw, offset, 32)
            end = offset + length
            if end > len(raw):
                raise ReportingUnsupported("Truncated length-delimited field")
            body = raw[offset:end]
            offset = end
        else:
            raise ReportingUnsupported("Unsupported protobuf wire type")
        if offset > len(raw):
            raise ReportingUnsupported("Truncated fixed-width field")
        result.append(_Field(number, wire, raw[start:offset], body))
    return result


def _varint(value: int) -> bytes:
    result = bytearray()
    while value > 127:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def _binary(number: int, body: bytes) -> bytes:
    return _varint(number * 8 + 2) + _varint(len(body)) + body


def _select(
    raw: bytes, path: tuple[int, ...], budget: _Budget, metadata: list[tuple[bytes, ...]], shapes
) -> bytes:
    selected = []
    shape = shapes[path]
    for field in _fields(raw, budget):
        rule = shape.get(field.number)
        if rule is None or rule[0] != field.wire:
            raise ReportingUnsupported("Field is outside the supported reporting wire profile")
        action = rule[1]
        if action == "keep":
            selected.append((field.number, field.raw))
        elif action == "nested":
            child = _select(field.body, path + (field.number,), budget, metadata, shapes)
            # Original DEX drops an empty filtered child. It does not fall back
            # to the child's unfiltered bytes as the decompiler's phi suggests.
            if child:
                selected.append((field.number, _binary(field.number, child)))
        elif action in ("metadata", "metadata_with_adv"):
            secrets = []
            for item in _fields(field.body, budget):
                if action == "metadata_with_adv" and item.number == 1 and item.wire == 2:
                    device = _fields(item.body, budget)
                    if ([(part.number, part.wire) for part in device] != [(1, 2), (2, 0)]
                            or len(device[0].body) != 10):
                        raise ReportingUnsupported("Unsupported sender device-list metadata")
                    continue
                if action == "metadata_with_adv" and item.number == 2 and item.raw == b"\x10\x02":
                    continue
                if item.number != 3 or item.wire != 2:
                    raise ReportingUnsupported("Only metadata.secret3 is supported")
                secrets.append(item.body)
            metadata.append(tuple(secrets))
        # Known excluded primitive fields are intentionally not emitted.
    # Python's sort is stable for equal numbers. Kept primitive fragments retain
    # their original keys/lengths/values, including valid nonminimal encodings.
    return b"".join(fragment for _, fragment in sorted(selected, key=lambda item: item[0]))


def _process(serialized: bytes, shapes) -> tuple[bytes | None, list[tuple[bytes, ...]]]:
    if not isinstance(serialized, bytes) or len(serialized) > _MAX_SERIALIZED_BYTES:
        raise ReportingUnsupported("Serialized Message must be bytes within the local bound")
    metadata = []
    filtered = _select(serialized, (), _Budget(), metadata, shapes)
    return filtered or None, metadata


def filter_reporting_content_v2(serialized: bytes) -> bytes | None:
    """Filter supported text wire slices; return None if v2 content is empty.

    Metadata is omitted from normalized content. This function checks its field
    shapes; only the token helper additionally requires one 32-byte secret.
    It never guesses another reporting version when the result is empty.
    """
    return _process(serialized, _TEXT_SHAPES)[0]


def reporting_token_v2(
    serialized: bytes, *, id: str, actor_base_jid: str, chat_base_jid: str
) -> bytes:
    """Generate the 16-byte v2 token from current serialized text and secret.

    A unique metadata35 with a unique secret3 is mandatory. There is no model/DB
    fallback, secret generation, persisted token reuse, or version negotiation.
    """
    return _text_reporting_token(serialized, _TEXT_SHAPES, id, actor_base_jid, chat_base_jid)


def text_reply_reporting_token_v2(
    serialized: bytes, *, id: str, actor_base_jid: str, chat_base_jid: str
) -> bytes:
    """Generate a reply token from its text; the quoted snapshot is excluded."""
    return _text_reporting_token(serialized, _TEXT_REPLY_SHAPES, id, actor_base_jid, chat_base_jid)


def _text_reporting_token(serialized, shapes, id, actor_base_jid, chat_base_jid):
    filtered, metadata = _process(serialized, shapes)
    if len(metadata) != 1 or len(metadata[0]) != 1:
        raise ReportingUnsupported("A unique metadata35.secret3 is required")
    key = derive_reporting_key(metadata[0][0], id, actor_base_jid, chat_base_jid)
    if filtered is None:
        raise ReportingUnsupported("No supported v2 text content remains")
    return hmac.digest(key, filtered, "sha256")[:16]


def direct_image_reporting_token_v2(
    serialized: bytes, *, id: str, actor_base_jid: str, chat_base_jid: str
) -> bytes:
    """Generate the 16-byte token for a supported ordinary direct JPEG."""
    if not isinstance(actor_base_jid, str) or _BASE_LID.fullmatch(actor_base_jid) is None:
        raise ReportingUnsupported("Expected a primary actor LID")
    if not isinstance(chat_base_jid, str) or _BASE_LID.fullmatch(chat_base_jid) is None:
        raise ReportingUnsupported("Expected a primary chat LID")
    if not isinstance(serialized, bytes) or len(serialized) > _MAX_SERIALIZED_BYTES:
        raise ReportingUnsupported("Serialized Message must be bytes within the local bound")
    budget = _Budget()
    roots = [field for field in _fields(serialized, budget) if field.number != 35]
    if len(roots) != 1 or roots[0].number != 3 or roots[0].wire != 2:
        raise ReportingUnsupported("Expected one ordinary direct image")
    image = _fields(roots[0].body, budget)
    mime = [field.body for field in image if field.number == 2]
    media_keys = [field.body for field in image if field.number == 8]
    paths = [field.body for field in image if field.number == 11]
    if mime != [b"image/jpeg"]:
        raise ReportingUnsupported("Expected one image/jpeg MIME field")
    if len(media_keys) != 1 or media_keys[0] is None or len(media_keys[0]) != 32:
        raise ReportingUnsupported("Expected one 32-byte image media key")
    if len(paths) != 1 or not paths[0]:
        raise ReportingUnsupported("Expected one nonempty image direct path")
    filtered, metadata = _process(serialized, _DIRECT_IMAGE_SHAPES)
    if len(metadata) != 1 or len(metadata[0]) != 1:
        raise ReportingUnsupported("A unique metadata35.secret3 is required")
    key = derive_reporting_key(metadata[0][0], id, actor_base_jid, chat_base_jid)
    return hmac.digest(key, filtered, "sha256")[:16]


def view_once_image_reporting_token_v2(
    serialized: bytes, *, id: str, actor_base_jid: str, chat_base_jid: str
) -> bytes:
    """Generate the observed direct view-once photo token with explicit LIDs."""
    return _view_once_reporting_token_v2(
        serialized, id=id, actor_base_jid=actor_base_jid, chat_base_jid=chat_base_jid, image_only=True,
    )


def view_once_media_reporting_token_v2(
    serialized: bytes, *, id: str, actor_base_jid: str, chat_base_jid: str
) -> bytes:
    """Generate an observed direct view-once media token with explicit LIDs."""
    return _view_once_reporting_token_v2(
        serialized, id=id, actor_base_jid=actor_base_jid, chat_base_jid=chat_base_jid, image_only=False,
    )


def _view_once_reporting_token_v2(serialized, *, id, actor_base_jid, chat_base_jid, image_only):
    if not isinstance(actor_base_jid, str) or _BASE_LID.fullmatch(actor_base_jid) is None:
        raise ReportingUnsupported("Expected a primary actor LID")
    if not isinstance(chat_base_jid, str) or _BASE_LID.fullmatch(chat_base_jid) is None:
        raise ReportingUnsupported("Expected a primary chat LID")
    if not isinstance(serialized, bytes) or len(serialized) > _MAX_SERIALIZED_BYTES:
        raise ReportingUnsupported("Serialized Message must be bytes within the local bound")
    budget = _Budget()
    roots = [field for field in _fields(serialized, budget) if field.number != 35]
    if (len(roots) != 1 or roots[0].number not in _VIEW_ONCE_SHAPES or roots[0].wire != 2
            or (image_only and roots[0].number != 3)):
        raise ReportingUnsupported("Expected one supported direct view-once media")
    shapes, flag_number = _VIEW_ONCE_SHAPES[roots[0].number]
    flags = [field.raw for field in _fields(roots[0].body, budget) if field.number == flag_number]
    if flags != [_varint(flag_number * 8) + b"\x01"]:
        raise ReportingUnsupported("Expected one direct media with view_once=true")
    filtered, metadata = _process(serialized, shapes)
    if len(metadata) != 1 or len(metadata[0]) != 1 or filtered is None:
        raise ReportingUnsupported("Expected view-once media fields and a unique metadata35.secret3")
    key = derive_reporting_key(metadata[0][0], id, actor_base_jid, chat_base_jid)
    return hmac.digest(key, filtered, "sha256")[:16]


def _group_token_v2(
    serialized: bytes, shapes, *, id: str, actor_base_jid: str, group_jid: str, message_secret: bytes | None = None
) -> bytes:
    actor = _ascii(actor_base_jid, "primary actor LID", _MAX_JID_BYTES)
    group = _ascii(group_jid, "group JID", _MAX_JID_BYTES)
    if _BASE_LID.fullmatch(actor_base_jid) is None or _GROUP_JID.fullmatch(group_jid) is None:
        raise ReportingUnsupported("Expected a primary LID and numeric group JID")
    filtered, metadata = _process(serialized, shapes)
    if message_secret is None:
        if len(metadata) != 1 or len(metadata[0]) != 1 or len(metadata[0][0]) != 32:
            raise ReportingUnsupported("A unique 32-byte metadata35.secret3 is required")
        message_secret = metadata[0][0]
    elif metadata or not isinstance(message_secret, bytes) or len(message_secret) != 32:
        raise ReportingUnsupported("Expected a detached 32-byte event secret")
    if filtered is None:
        raise ReportingUnsupported("No supported v2 group content remains")
    info = _ascii(id, "message ID", _MAX_ID_BYTES) + actor + group + _REPORT_LABEL
    key = _derive_key(message_secret, info)
    return hmac.digest(key, filtered, "sha256")[:16]


def group_reporting_token_v2(
    serialized: bytes, *, id: str, actor_base_jid: str, group_jid: str, poll_field: int = 64
) -> bytes:
    """Generate a group poll token from the selected protobuf field and LID route."""
    if poll_field not in _GROUP_POLL_SHAPES:
        raise ReportingUnsupported("Expected poll creation field 49 or 64")
    return _group_token_v2(serialized, _GROUP_POLL_SHAPES[poll_field], id=id,
                           actor_base_jid=actor_base_jid, group_jid=group_jid)


def group_text_reply_reporting_token_v2(
    serialized: bytes, *, id: str, actor_base_jid: str, group_jid: str
) -> bytes:
    """Generate the v2 token for an ordinary group text reply."""
    return _group_token_v2(serialized, _TEXT_REPLY_SHAPES, id=id,
                           actor_base_jid=actor_base_jid, group_jid=group_jid)


def group_media_reporting_token_v2(
    serialized: bytes, *, id: str, actor_base_jid: str, group_jid: str
) -> bytes:
    """Sign an ordinary group photo or video with the v2 media field filter."""
    if not isinstance(serialized, bytes) or len(serialized) > _MAX_SERIALIZED_BYTES:
        raise ReportingUnsupported("Serialized Message must be bytes within the local bound")
    budget = _Budget()
    roots = [field for field in _fields(serialized, budget) if field.number != 35]
    if len(roots) != 1 or roots[0].number not in (3, 9) or roots[0].wire != 2:
        raise ReportingUnsupported("Expected one ordinary group photo or video")
    root, = roots
    if root.number == 3:
        shapes, mime, key, path, flags = _STATUS_IMAGE_SHAPES, b"image/jpeg", 8, 11, (25,)
    else:
        shapes, mime, key, path, flags = _STATUS_VIDEO_SHAPES, b"video/mp4", 6, 13, (8, 20)
    parts = _fields(root.body, budget)
    media_keys = [part.body for part in parts if part.number == key]
    paths = [part.body for part in parts if part.number == path]
    if ([part.body for part in parts if part.number == 2] != [mime]
            or len(media_keys) != 1 or len(media_keys[0] or b"") != 32
            or len(paths) != 1 or not paths[0]
            or any(part.raw != _varint(part.number << 3) + b"\x00" for part in parts if part.number in flags)):
        raise ReportingUnsupported("Unsupported ordinary group media descriptor")
    # The Web v2 field map excludes timer context; only forwarding fields 21 and 22 contribute.
    shapes = {**shapes, (root.number, 17): {
        **_STATUS_MEDIA_CONTEXT, 25: (0, "drop"), 26: (0, "drop"), 32: (2, "drop"),
    }}
    return _group_token_v2(serialized, shapes, id=id, actor_base_jid=actor_base_jid, group_jid=group_jid)


def group_event_edit_reporting_token_v2(
    serialized_edit: bytes, *, id: str, actor_base_jid: str, group_jid: str, message_secret: bytes | None = None
) -> bytes:
    """Generate the event edit token from inner plaintext and the edit stanza ID."""
    return _group_token_v2(serialized_edit, _GROUP_EVENT_EDIT_SHAPES, id=id,
                           actor_base_jid=actor_base_jid, group_jid=group_jid, message_secret=message_secret)


def poll_edit_reporting_token_v2(serialized_edit, *, id, actor_base_jid, chat_base_jid, message_secret):
    actor = _ascii(actor_base_jid, "poll editor LID", _MAX_JID_BYTES)
    chat = _ascii(chat_base_jid, "poll chat JID", _MAX_JID_BYTES)
    if _BASE_LID.fullmatch(actor_base_jid) is None or not (
        _BASE_LID.fullmatch(chat_base_jid) or _GROUP_JID.fullmatch(chat_base_jid)
    ):
        raise ReportingUnsupported("Expected a primary LID and an ordinary chat JID")
    filtered, metadata = _process(serialized_edit, _POLL_EDIT_SHAPES)
    if filtered is None or metadata or not isinstance(message_secret, bytes) or len(message_secret) != 32:
        raise ReportingUnsupported("Expected a poll edit and a detached poll secret")
    info = _ascii(id, "message ID", _MAX_ID_BYTES) + actor + chat + _REPORT_LABEL
    return hmac.digest(_derive_key(message_secret, info), filtered, "sha256")[:16]


def _status_reporting_token_v2(serialized, shapes, *, id, actor_base_jid, phone_author=False):
    actor = _ascii(actor_base_jid, "primary Status publisher LID", _MAX_JID_BYTES)
    if phone_author:
        if _BASE_JID.fullmatch(actor_base_jid) is None or not actor_base_jid.endswith("@s.whatsapp.net"):
            raise ReportingUnsupported("Expected a primary Status publisher phone JID")
    elif _BASE_LID.fullmatch(actor_base_jid) is None:
        raise ReportingUnsupported("Expected a primary Status publisher LID")
    filtered, metadata = _process(serialized, shapes)
    if len(metadata) != 1 or len(metadata[0]) != 1 or len(metadata[0][0]) != 32:
        raise ReportingUnsupported("A unique 32-byte metadata35.secret3 is required")
    if filtered is None:
        raise ReportingUnsupported("No supported v2 Status content remains")
    info = _ascii(id, "Status stanza ID", _MAX_ID_BYTES) + actor + b"status@broadcast" + _REPORT_LABEL
    key = _derive_key(metadata[0][0], info)
    return hmac.digest(key, filtered, "sha256")[:16]


def status_text_reporting_token_v2(serialized: bytes, *, id: str, actor_base_jid: str) -> bytes:
    """Generate the 16-byte token for ordinary text Status under the publisher's LID."""
    return _status_reporting_token_v2(serialized, _STATUS_TEXT_SHAPES, id=id, actor_base_jid=actor_base_jid)


def native_status_text_reporting_token_v2(serialized: bytes, *, id: str, actor_base_jid: str) -> bytes:
    """Verify a compact native text Status with the publisher's phone JID."""
    return _status_reporting_token_v2(serialized, _STATUS_TEXT_SHAPES, id=id,
                                     actor_base_jid=actor_base_jid, phone_author=True)


def status_media_reporting_token_v2(serialized: bytes, *, id: str, actor_base_jid: str) -> bytes:
    """Generate the Status token using the native image or video field filter."""
    if not isinstance(serialized, bytes) or len(serialized) > _MAX_SERIALIZED_BYTES:
        raise ReportingUnsupported("Serialized Message must be bytes within the local bound")
    roots = [field.number for field in _fields(serialized, _Budget()) if field.number != 35]
    if roots not in ([3], [9]):
        raise ReportingUnsupported("Expected one image or video Status")
    shapes = _STATUS_IMAGE_SHAPES if roots == [3] else _STATUS_VIDEO_SHAPES
    return _status_reporting_token_v2(serialized, shapes, id=id, actor_base_jid=actor_base_jid)


__all__ = [
    "ReportingUnsupported",
    "derive_reporting_key",
    "direct_image_reporting_token_v2",
    "filter_reporting_content_v2",
    "group_event_edit_reporting_token_v2",
    "group_media_reporting_token_v2",
    "group_reporting_token_v2",
    "native_status_text_reporting_token_v2",
    "group_text_reply_reporting_token_v2",
    "poll_edit_reporting_token_v2",
    "reporting_token_v2",
    "text_reply_reporting_token_v2",
    "status_media_reporting_token_v2",
    "status_text_reporting_token_v2",
    "view_once_image_reporting_token_v2",
    "view_once_media_reporting_token_v2",
]
