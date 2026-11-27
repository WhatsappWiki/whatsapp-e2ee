"""Business protobufs for the sampled ordinary group event profile."""

import re
from dataclasses import dataclass, field, replace
from hmac import compare_digest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from google.protobuf.message import DecodeError

from . import payload
from .schema.message_pb2 import EventResponse as _Response
from .stanza import parse_jid

_MAX_BYTES = 8192
_JOIN_LINK = re.compile(r"https://call\.whatsapp\.com/(?:voice|video|audio)/[A-Za-z0-9_-]{16,128}")
RESPONSES = ("going", "not_going", "maybe")


@dataclass(frozen=True)
class EventDetails:
    title: str
    description: str | None
    start_time: int
    reminder_offset: int = 3600
    canceled: bool = False
    end_time: int | None = None
    location: str | None = None
    join_link: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class EventCreation:
    details: EventDetails
    secret: bytes = field(repr=False)


@dataclass(frozen=True)
class EventChange:
    details: EventDetails
    timestamp_ms: int


@dataclass(frozen=True)
class EncryptedEventEdit:
    group: str
    event_id: str
    iv: bytes
    ciphertext: bytes = field(repr=False)
    author: str | None = None
    message_secret: bytes | None = field(default=None, repr=False)


@dataclass(frozen=True)
class DirectEventEdit:
    remote_jid: str
    event_id: str
    iv: bytes
    ciphertext: bytes = field(repr=False)
    message_secret: bytes = field(repr=False)


@dataclass(frozen=True)
class EventResponse:
    response: str
    timestamp_ms: int


@dataclass(frozen=True)
class EncryptedEventResponse:
    group: str
    event_id: str
    creator: str
    iv: bytes
    ciphertext: bytes = field(repr=False)


@dataclass(frozen=True)
class DirectEventResponse:
    remote_jid: str
    event_id: str
    iv: bytes
    ciphertext: bytes = field(repr=False)


def details(title, description, start_time, *, reminder_offset=3600, canceled=False, end_time=None, location=None,
            join_link=None):
    if not isinstance(title, str) or not title.strip():
        raise ValueError("Expected a nonempty event title")
    if description is not None and not isinstance(description, str):
        raise ValueError("Expected event description text or None")
    if len(title.encode()) + len((description or "").encode()) > _MAX_BYTES:
        raise ValueError("Event text exceeds the local payload limit")
    if type(start_time) is not int or not 0 < start_time < 1 << 63:
        raise ValueError("Expected a positive event start time in Unix seconds")
    if end_time is not None and (type(end_time) is not int or not start_time <= end_time < 1 << 63):
        raise ValueError("Event end time must be at or after the start time")
    if location is not None and (not isinstance(location, str) or len(location.encode()) > 4096):
        raise ValueError("Expected bounded event location text")
    if join_link is not None and (not isinstance(join_link, str) or not _JOIN_LINK.fullmatch(join_link)):
        raise ValueError("Expected a canonical WhatsApp call link")
    if type(reminder_offset) is not int or not 0 < reminder_offset < 1 << 63:
        raise ValueError("Expected a positive event reminder offset in seconds")
    if type(canceled) is not bool:
        raise ValueError("Event cancellation must be a boolean")
    description = (description or "").strip() or None
    return EventDetails(title.strip(), description, start_time, reminder_offset, canceled,
                        end_time, (location or "").strip() or None, join_link)


def _secret(value):
    if not isinstance(value, bytes) or len(value) != 32:
        raise ValueError("Expected a 32-byte event message secret")
    return value


def _body(body, value, *, web=False):
    value = details(value.title, value.description, value.start_time,
                    reminder_offset=3600 if web else value.reminder_offset, canceled=value.canceled,
                    end_time=value.end_time, location=value.location, join_link=value.join_link)
    body.canceled = value.canceled
    body.title = value.title
    if value.description is not None:
        body.description = value.description
    if value.location is not None:
        body.location.name = value.location
    if value.join_link is not None:
        body.join_link = value.join_link
    body.start_time = value.start_time
    if value.end_time is not None:
        body.end_time = value.end_time
    body.schedule_call = False
    if not web:
        body.extra_guests_allowed = False
        body.has_reminder = True
        body.reminder_offset = value.reminder_offset


def encode_creation(value, *, web=False):
    if value.details.canceled:
        raise ValueError("A newly created event must be active")
    if web and (type(value.details.reminder_offset) is not int or value.details.reminder_offset != 0):
        raise ValueError("A Web event has no shared reminder offset")
    message = payload.Message()
    message.message_context_info.message_secret = _secret(value.secret)
    _body(message.event_message, value.details, web=web)
    raw = message.SerializeToString()
    if len(raw) > _MAX_BYTES:
        raise ValueError("Event creation exceeds the local payload limit")
    return raw


def _parse(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= _MAX_BYTES:
        raise ValueError("Expected bounded event protobuf bytes")
    try:
        message = payload.parse(raw)
    except DecodeError as error:
        raise ValueError("Invalid event protobuf") from error
    return message, tuple(field.name for field, _ in message.ListFields())


def _details(body, *, web=False):
    description = body.description if body.HasField("description") else None
    location = body.location
    if location.HasField("degrees_latitude") != location.HasField("degrees_longitude"):
        raise ValueError("Event coordinates must include latitude and longitude")
    value = details(body.title, description, body.start_time, canceled=body.canceled,
                    reminder_offset=3600 if web else body.reminder_offset,
                    end_time=body.end_time if body.HasField("end_time") else None,
                    location=location.name or location.address or None,
                    join_link=body.join_link if body.HasField("join_link") else None)
    return replace(value, reminder_offset=0) if web else value


def decode_creation(raw, *, official=False):
    message, names = _parse(raw)
    if names != ("message_context_info", "event_message"):
        raise ValueError("Unsupported event creation branch")
    body = message.event_message
    secret = message.message_context_info.message_secret
    if official and not body.HasField("has_reminder") and not body.HasField("reminder_offset"):
        body.ClearField("context_info")
        normalized = message.SerializeToString()
        message.DiscardUnknownFields()
        allowed = {"canceled", "title", "description", "location", "join_link", "start_time", "end_time", "schedule_call"}
        if (normalized != message.SerializeToString()
                or any(field.name not in allowed for field, _ in body.ListFields())
                or body.canceled or body.schedule_call):
            raise ValueError("Unsupported official event creation fields")
        return EventCreation(_details(body, web=True), _secret(secret))
    result = EventCreation(_details(body), secret)
    if encode_creation(result) != raw:
        raise ValueError("Unexpected ordinary event creation fields")
    return result


def _primary(value, server):
    address = parse_jid(value)
    if (address.server != server or not address.user or address.device or address.integrator is not None
            or str(address) != value):
        raise ValueError("Expected a canonical primary event JID")


def _reference(group, event_id):
    _primary(group, "g.us")
    _event_id(event_id)


def _event_id(event_id):
    if not isinstance(event_id, str) or not event_id or len(event_id.encode()) > 128 or "\0" in event_id:
        raise ValueError("Expected a bounded original event ID")


def _own_key(target, group, event_id):
    target.remote_jid = group
    target.from_me = True
    target.id = event_id


def _edit_box(original, event_id, author):
    _primary(author, "lid")
    return _box(original, event_id + author + author + "Event Edit")


def _box(original, info):
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=bytes(32),
               info=info.encode()).derive(_secret(original.secret))
    return AESGCM(key)


def edit_plaintext(original, change, *, group, event_id, web_author=None):
    _reference(group, event_id)
    if web_author is not None:
        _primary(web_author, "lid")
    return _edit_plaintext(original, change, group, event_id, web=web_author is not None, participant=web_author)


def _edit_plaintext(original, change, remote_jid, event_id, *, web, participant=None):
    if type(change.timestamp_ms) is not int or not 0 < change.timestamp_ms < 1 << 63:
        raise ValueError("Expected a positive event edit timestamp in Unix milliseconds")
    message = payload.Message()
    protocol = message.protocol_message
    _own_key(protocol.key, remote_jid, event_id)
    protocol.type = 14
    body = protocol.edited_message.event_message
    _body(body, change.details, web=web)
    protocol.timestamp_ms = change.timestamp_ms
    if web:
        if participant is not None:
            protocol.key.participant = participant
        body.ClearField("schedule_call")
    else:
        message.message_context_info.message_secret = _secret(original.secret)
    return message.SerializeToString()


def _edit_outer(value):
    message = payload.Message()
    body = message.secret_encrypted_message
    if isinstance(value, DirectEventEdit):
        _own_key(body.target_message_key, value.remote_jid, value.event_id)
        message.message_context_info.message_secret = value.message_secret
    else:
        _own_key(body.target_message_key, value.group, value.event_id)
    if isinstance(value, EncryptedEventEdit) and value.author is not None:
        body.target_message_key.participant = value.author
        message.message_context_info.message_secret = value.message_secret
    body.enc_payload = value.ciphertext
    body.enc_iv = value.iv
    body.secret_enc_type = 1
    return message.SerializeToString()


def encode_edit(original, change, *, group, event_id, author, iv, web=False):
    if not isinstance(iv, bytes) or len(iv) != 12:
        raise ValueError("Expected a 12-byte event edit IV")
    plaintext = edit_plaintext(original, change, group=group, event_id=event_id,
                               web_author=author if web else None)
    ciphertext = _edit_box(original, event_id, author).encrypt(iv, plaintext, None)
    raw = _edit_outer(EncryptedEventEdit(group, event_id, iv, ciphertext,
                                        author if web else None, _secret(original.secret) if web else None))
    if len(raw) > _MAX_BYTES:
        raise ValueError("Event edit exceeds the local payload limit")
    return raw


def encode_direct_edit(original, change, *, remote_jid, event_id, author, iv):
    _direct_reference(remote_jid, event_id)
    if not isinstance(iv, bytes) or len(iv) != 12:
        raise ValueError("Expected a 12-byte event edit IV")
    plain = _edit_plaintext(original, change, remote_jid, event_id, web=True)
    ciphertext = _edit_box(original, event_id, author).encrypt(iv, plain, None)
    raw = _edit_outer(DirectEventEdit(remote_jid, event_id, iv, ciphertext, _secret(original.secret)))
    if len(raw) > _MAX_BYTES:
        raise ValueError("Event edit exceeds the local payload limit")
    return raw


def decode_direct_edit(raw):
    message, names = _parse(raw)
    if names != ("message_context_info", "secret_encrypted_message"):
        raise ValueError("Unsupported direct event edit branch")
    body = message.secret_encrypted_message
    key = body.target_message_key
    _direct_reference(key.remote_jid, key.id)
    if not key.from_me or len(body.enc_iv) != 12 or len(body.enc_payload) <= 16 or body.secret_enc_type != 1:
        raise ValueError("Invalid direct event edit")
    metadata = message.message_context_info
    result = DirectEventEdit(key.remote_jid, key.id, body.enc_iv, body.enc_payload, _secret(metadata.message_secret))
    metadata.ClearField("device_list_metadata")
    metadata.ClearField("device_list_metadata_version")
    if _edit_outer(result) != message.SerializeToString():
        raise ValueError("Unexpected direct event edit fields")
    return result


def decode_edit(raw, *, official=False):
    message, names = _parse(raw)
    web_edit = official and names == ("message_context_info", "secret_encrypted_message")
    if names != ("secret_encrypted_message",) and not web_edit:
        raise ValueError("Unsupported event edit branch")
    body = message.secret_encrypted_message
    key = body.target_message_key
    _reference(key.remote_jid, key.id)
    if not key.from_me or len(body.enc_iv) != 12 or len(body.enc_payload) <= 16 or body.secret_enc_type != 1:
        raise ValueError("Expected a sampled encrypted event edit")
    author = message_secret = None
    if web_edit:
        author = key.participant
        _primary(author, "lid")
        message_secret = _secret(message.message_context_info.message_secret)
    result = EncryptedEventEdit(key.remote_jid, key.id, body.enc_iv, body.enc_payload, author, message_secret)
    if _edit_outer(result) != raw:
        raise ValueError("Unexpected event edit wrapper fields")
    return result


def open_edit(original, value, *, author):
    _reference(value.group, value.event_id)
    if value.author is not None and (
        value.author != author or not compare_digest(_secret(value.message_secret), original.secret)
    ):
        raise ValueError("Event edit reference does not match the authenticated original")
    raw = _decrypt_edit(original, value, author)
    message, names = _parse(raw)
    if value.author is not None:
        return _open_web_edit(message, names, value.group, value.event_id, value.author)
    if names != ("protocol_message", "message_context_info"):
        raise ValueError("Unsupported event edit plaintext")
    protocol = message.protocol_message
    change = EventChange(_details(protocol.edited_message.event_message), protocol.timestamp_ms)
    if edit_plaintext(original, change, group=value.group, event_id=value.event_id) != raw:
        raise ValueError("Unexpected event edit plaintext fields")
    return change


def open_direct_edit(original, value, *, author):
    _direct_reference(value.remote_jid, value.event_id)
    if not compare_digest(_secret(value.message_secret), _secret(original.secret)):
        raise ValueError("Event edit secret does not match the original")
    message, names = _parse(_decrypt_edit(original, value, author))
    return _open_web_edit(message, names, value.remote_jid, value.event_id)


def _decrypt_edit(original, value, author):
    try:
        return _edit_box(original, value.event_id, author).decrypt(value.iv, value.ciphertext, None)
    except InvalidTag as error:
        raise ValueError("Invalid event edit authentication") from error


def _open_web_edit(message, names, remote_jid, event_id, participant=None):
    protocol = message.protocol_message
    key = protocol.key
    body = protocol.edited_message.event_message
    if (
        names != ("protocol_message",)
        or tuple(field.name for field, _ in protocol.ListFields()) != (
            "key", "type", "edited_message", "timestamp_ms",
        )
        or protocol.type != 14
        or not 0 < protocol.timestamp_ms < 1 << 63
        or not key.HasField("from_me") or not key.from_me
        or key.remote_jid != remote_jid or key.id != event_id
        or (key.participant if key.HasField("participant") else None) != participant
        or tuple(field.name for field, _ in protocol.edited_message.ListFields()) != ("event_message",)
        or any(field.name not in {"canceled", "title", "description", "location", "join_link", "start_time", "end_time"}
               for field, _ in body.ListFields())
    ):
        raise ValueError("Unexpected Web event edit plaintext fields")
    normalized = message.SerializeToString()
    message.DiscardUnknownFields()
    if message.SerializeToString() != normalized:
        raise ValueError("Unexpected Web event edit protobuf fields")
    return EventChange(_details(body, web=True), protocol.timestamp_ms)


def _response_plaintext(value, *, web=False):
    if value.response not in RESPONSES:
        raise ValueError("Expected going, not_going, or maybe")
    if type(value.timestamp_ms) is not int or not 0 < value.timestamp_ms < 1 << 63:
        raise ValueError("Expected a positive RSVP timestamp in Unix milliseconds")
    message = _Response(response=RESPONSES.index(value.response) + 1, timestamp_ms=value.timestamp_ms)
    if not web:
        message.extra_guest_count = 0
    return message.SerializeToString()


def _response_outer(value):
    direct = isinstance(value, DirectEventResponse)
    message = payload.Message()
    body = message.enc_event_response_message
    body.event_key.remote_jid = value.remote_jid if direct else value.group
    body.event_key.from_me = False
    body.event_key.id = value.event_id
    if not direct:
        body.event_key.participant = value.creator
    body.enc_payload = value.ciphertext
    body.enc_iv = value.iv
    return message.SerializeToString()


def _response_box(original, event_id, creator, actor):
    _primary(creator, "lid")
    _primary(actor, "lid")
    if creator == actor:
        raise ValueError("RSVP must come from a different member than the event creator")
    return _box(original, event_id + creator + actor + "Event Response"), (event_id + "\0" + actor).encode()


def encode_response(original, response, *, group, event_id, creator, actor, iv, web=False):
    _reference(group, event_id)
    if not isinstance(iv, bytes) or len(iv) != 12:
        raise ValueError("Expected a 12-byte event response IV")
    box, aad = _response_box(original, event_id, creator, actor)
    ciphertext = box.encrypt(iv, _response_plaintext(response, web=web), aad)
    return _response_outer(EncryptedEventResponse(group, event_id, creator, iv, ciphertext))


def _direct_reference(remote_jid, event_id):
    server = parse_jid(remote_jid).server
    if server not in ("lid", "s.whatsapp.net"):
        raise ValueError("Expected a direct event peer JID")
    _primary(remote_jid, server)
    _event_id(event_id)


def encode_direct_response(original, response, *, remote_jid, event_id, creator, actor, iv, web=True):
    _direct_reference(remote_jid, event_id)
    if not isinstance(iv, bytes) or len(iv) != 12:
        raise ValueError("Expected a 12-byte event response IV")
    box, aad = _response_box(original, event_id, creator, actor)
    ciphertext = box.encrypt(iv, _response_plaintext(response, web=web), aad)
    return _response_outer(DirectEventResponse(remote_jid, event_id, iv, ciphertext))


def decode_direct_response(raw):
    message, names = _parse(raw)
    if names not in (("enc_event_response_message",), ("message_context_info", "enc_event_response_message")):
        raise ValueError("Unsupported direct event response branch")
    body = message.enc_event_response_message
    key = body.event_key
    _direct_reference(key.remote_jid, key.id)
    if key.from_me or len(body.enc_iv) != 12 or len(body.enc_payload) <= 16:
        raise ValueError("Invalid direct event response")
    result = DirectEventResponse(key.remote_jid, key.id, body.enc_iv, body.enc_payload)
    message.ClearField("message_context_info")
    if message.SerializeToString() != _response_outer(result):
        raise ValueError("Unexpected direct event response fields")
    return result


def decode_response(raw):
    message, names = _parse(raw)
    if names != ("enc_event_response_message",):
        raise ValueError("Unsupported event response branch")
    body = message.enc_event_response_message
    key = body.event_key
    _reference(key.remote_jid, key.id)
    _primary(key.participant, "lid")
    if key.from_me or len(body.enc_iv) != 12 or len(body.enc_payload) <= 16:
        raise ValueError("Expected a sampled encrypted peer response")
    result = EncryptedEventResponse(key.remote_jid, key.id, key.participant, body.enc_iv, body.enc_payload)
    if _response_outer(result) != raw:
        raise ValueError("Unexpected event response wrapper fields")
    return result


def open_response(original, value, *, actor):
    _reference(value.group, value.event_id)
    return _open_response(original, value, value.creator, actor)


def open_direct_response(original, value, *, creator, actor):
    _direct_reference(value.remote_jid, value.event_id)
    return _open_response(original, value, creator, actor)


def _open_response(original, value, creator, actor):
    box, aad = _response_box(original, value.event_id, creator, actor)
    message = _Response()
    try:
        raw = box.decrypt(value.iv, value.ciphertext, aad)
        message.ParseFromString(raw)
    except (InvalidTag, DecodeError) as error:
        raise ValueError("Invalid event response authentication or protobuf") from error
    if not 1 <= message.response <= len(RESPONSES):
        raise ValueError("Unsupported event response")
    result = EventResponse(RESPONSES[message.response - 1], message.timestamp_ms)
    if _response_plaintext(result, web=not message.HasField("extra_guest_count")) != raw:
        raise ValueError("Unexpected event response plaintext fields")
    return result


__all__ = [
    "DirectEventEdit", "DirectEventResponse", "EncryptedEventEdit", "EncryptedEventResponse", "EventChange",
    "EventCreation", "EventDetails", "EventResponse", "RESPONSES", "decode_creation", "decode_direct_edit",
    "decode_direct_response", "decode_edit", "decode_response", "details", "edit_plaintext", "encode_creation",
    "encode_direct_edit", "encode_direct_response", "encode_edit", "encode_response", "open_direct_edit",
    "open_direct_response", "open_edit", "open_response",
]
