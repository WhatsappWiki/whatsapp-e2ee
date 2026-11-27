"""Business payloads for ordinary polls and authenticated votes."""

import hashlib
from dataclasses import dataclass, field, replace
from hmac import compare_digest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from google.protobuf.message import DecodeError

from . import content, payload
from .schema.message_pb2 import PollVoteSelection as _Selection
from .stanza import parse_jid

_MAX_BYTES = 8192
POLL_EDIT_SECRET_TYPE = 4


@dataclass(frozen=True)
class PollCreation:
    question: str
    options: tuple[str, ...]
    allow_multiple: bool
    secret: bytes = field(repr=False)
    extended: bool = False


@dataclass(frozen=True)
class PollVote:
    group: str
    poll_id: str
    sender_timestamp_ms: int
    question_hash: bytes
    iv: bytes
    ciphertext: bytes
    message_secret: bytes | None = field(default=None, repr=False)
    creator: str | None = None
    last_edit_stanza_id: str | None = None


@dataclass(frozen=True)
class DirectPollVote:
    remote_jid: str
    poll_id: str
    from_me: bool
    sender_timestamp_ms: int
    question_hash: bytes
    iv: bytes
    ciphertext: bytes
    participant: str | None = None
    last_edit_stanza_id: str | None = None


def _text(value):
    return isinstance(value, str) and bool(value.strip()) and len(value.encode()) <= _MAX_BYTES


def creation(question, options, allow_multiple, secret, *, extended=False):
    if not _text(question) or not isinstance(options, (tuple, list)) or not 2 <= len(options) <= 12:
        raise ValueError("Expected a poll question and 2 to 12 options")
    if any(not _text(option) for option in options) or len({option.strip() for option in options}) != len(options):
        raise ValueError("Poll options must be nonempty and distinct")
    if type(allow_multiple) is not bool or not isinstance(secret, bytes) or len(secret) != 32:
        raise ValueError("Expected the selection mode and a 32-byte poll secret")
    if type(extended) is not bool or extended and not allow_multiple:
        raise ValueError("Expected a sampled ordinary poll profile")
    return PollCreation(question, tuple(options), allow_multiple, secret, extended)


def encode_creation(value, *, web=False):
    value = creation(value.question, value.options, value.allow_multiple, value.secret, extended=value.extended)
    message = payload.Message()
    message.message_context_info.message_secret = value.secret
    # Ordinary Web polls use field 49 for multiple selections and field 64 for one.
    body = message.poll_creation_message_v1 if web and value.allow_multiple else message.poll_creation_message
    body.question = value.question
    for name in value.options:
        body.options.add(name=name)
    body.selectable_options_count = 0 if value.allow_multiple else 1
    if web or value.extended:
        body.content_type = 1
        body.poll_type = 0
    raw = message.SerializeToString()
    if len(raw) > _MAX_BYTES:
        raise ValueError("Poll creation exceeds the local payload limit")
    return raw


def _parse(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= _MAX_BYTES:
        raise ValueError("Expected bounded poll bytes")
    try:
        message = payload.parse(raw)
    except DecodeError as error:
        raise ValueError("Invalid poll protobuf") from error
    return message, tuple(item.name for item, _ in message.ListFields())


def decode_creation(raw, *, official=False):
    message, names = _parse(raw)
    if official and names == ("message_context_info", "poll_creation_message_v1"):
        body = message.poll_creation_message_v1
        if body.selectable_options_count not in (0, 1):
            raise ValueError("Unsupported official poll selection mode")
        return creation(body.question, [item.name for item in body.options],
                        body.selectable_options_count == 0, message.message_context_info.message_secret)
    if names != ("message_context_info", "poll_creation_message"):
        raise ValueError("Unsupported poll creation branch")
    body = message.poll_creation_message
    if not body.HasField("selectable_options_count") or body.selectable_options_count not in (0, 1):
        raise ValueError("Expected explicit poll selection mode")
    extended = body.HasField("content_type") or body.HasField("poll_type")
    result = creation(body.question, [item.name for item in body.options],
                      body.selectable_options_count == 0, message.message_context_info.message_secret,
                      extended=extended and not official)
    expected = encode_creation(result)
    if official:
        # Official ordinary polls can carry device metadata and the message
        # context (including disappearing-message fields) alongside the poll.
        message.message_context_info.Clear()
        message.message_context_info.message_secret = result.secret
        body.ClearField("context_info")
        if extended:
            if (not body.HasField("content_type") or body.content_type != 1
                    or not body.HasField("poll_type") or body.poll_type != 0):
                raise ValueError("Unexpected official poll profile")
            body.ClearField("content_type")
            body.ClearField("poll_type")
        raw = message.SerializeToString()
    if expected != raw:
        raise ValueError("Unexpected ordinary poll creation fields")
    return replace(result, extended=extended) if official and extended else result


def _address(value, server):
    address = parse_jid(value)
    if (address.server != server or not address.user or address.device or address.integrator is not None
            or str(address) != value):
        raise ValueError("Expected a canonical primary group or author JID")
    return value


def _reference(group, poll_id):
    _address(group, "g.us")
    _poll_id(poll_id)


def _poll_id(poll_id):
    if not isinstance(poll_id, str) or not poll_id or len(poll_id.encode()) > 128 or "\0" in poll_id:
        raise ValueError("Expected bounded original poll ID")


def _direct_reference(peer, poll_id):
    server = parse_jid(peer).server
    if server not in ("lid", "s.whatsapp.net"):
        raise ValueError("Expected a direct poll peer JID")
    _address(peer, server)
    _poll_id(poll_id)


def edit_key(value):
    if value.kind != "secret_encrypted":
        raise ValueError("Expected an encrypted poll edit")
    control = value.control
    key = control.key
    if (control.secret_enc_type != POLL_EDIT_SECRET_TYPE or key is None or key.from_me is not True
            or len(control.enc_iv or b"") != 12 or not 16 < len(control.enc_payload or b"") <= 2 * _MAX_BYTES
            or not value.metadata or len(value.metadata.message_secret or b"") != 32):
        raise ValueError("Invalid encrypted poll edit")
    _validate_edit_key(key)
    return key


def _validate_edit_key(key):
    if parse_jid(key.remote_jid).server == "g.us":
        _reference(key.remote_jid, key.id)
        if key.participant is None:
            raise ValueError("A group poll edit requires a participant")
        _address(key.participant, parse_jid(key.participant).server)
        if parse_jid(key.participant).server not in ("lid", "s.whatsapp.net"):
            raise ValueError("Invalid poll participant domain")
    else:
        _direct_reference(key.remote_jid, key.id)
        if key.participant is not None:
            raise ValueError("Unexpected participant in a direct poll edit")
    if key.from_me is not True:
        raise ValueError("Only the creator can edit a poll")


def edit_plaintext(original, question, *, key, timestamp_ms):
    _validate_edit_key(key)
    if not _text(question) or type(timestamp_ms) is not int or not 0 < timestamp_ms < 1 << 53:
        raise ValueError("Invalid poll question or edit time")
    message = payload.Message()
    body = message.poll_creation_message
    body.question = question
    for name in original.options:
        body.options.add(name=name)
    body.selectable_options_count = 0 if original.allow_multiple else 1
    return content.encode_protocol(content.Protocol(
        key=key, type=content.PROTOCOL_MESSAGE_EDIT, timestamp_ms=timestamp_ms,
        edited_message=message.SerializeToString(),
    ))


def _edit_cipher(original, poll_id, author):
    domain = parse_jid(author).server
    if domain not in ("lid", "s.whatsapp.net"):
        raise ValueError("Invalid poll author domain")
    _address(author, domain)
    info = (poll_id + author + author + "Poll Edit").encode()
    return AESGCM(HKDF(algorithm=hashes.SHA256(), length=32, salt=bytes(32), info=info).derive(original.secret))


def encode_edit(original, question, *, key, author, iv, timestamp_ms):
    if not isinstance(iv, bytes) or len(iv) != 12:
        raise ValueError("Expected a 12-byte poll edit IV")
    inner = edit_plaintext(original, question, key=key, timestamp_ms=timestamp_ms)
    encrypted = _edit_cipher(original, key.id, author).encrypt(iv, inner, None)
    raw = content.encode_secret_encrypted(content.SecretEncrypted(key, encrypted, iv, POLL_EDIT_SECRET_TYPE))
    return content.with_metadata(raw, content.MessageMetadata(message_secret=original.secret))


def open_edit(original, value, *, author):
    key = edit_key(value)
    if not compare_digest(value.metadata.message_secret, original.secret):
        raise ValueError("Poll edit secret differs from the original")
    try:
        raw = _edit_cipher(original, key.id, author).decrypt(value.control.enc_iv, value.control.enc_payload, None)
        inner = content.decode(raw)
    except (InvalidTag, DecodeError) as error:
        raise ValueError("Invalid poll edit authentication or plaintext") from error
    control = inner.control
    if (inner.kind != "protocol" or control.type != content.PROTOCOL_MESSAGE_EDIT or control.key != key
            or inner.inner is None or inner.inner.kind != "poll_creation_message"):
        raise ValueError("Unexpected poll edit plaintext")
    question = payload.parse(control.edited_message).poll_creation_message.question
    if edit_plaintext(original, question, key=key, timestamp_ms=control.timestamp_ms) != raw:
        raise ValueError("Poll edit changes fields other than the question")
    return question, control.timestamp_ms


def _cipher(original, poll_id, creator, voter):
    _address(creator, "lid")
    _address(voter, "lid")
    info = (poll_id + creator + voter + "Poll Vote").encode()
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=bytes(32), info=info).derive(original.secret)
    return AESGCM(key), (poll_id + "\0" + voter).encode()


def _hash(text):
    return hashlib.sha256(text.encode()).digest()


def selection(original, values):
    if (not isinstance(values, (tuple, list))
            or any(not isinstance(value, str) or value not in original.options for value in values)
            or len(set(values)) != len(values)
            or not original.allow_multiple and len(values) > 1):
        raise ValueError("Expected distinct options from the original poll within its selection limit")
    return tuple(values)


def _wire_vote(value):
    message = payload.Message()
    if value.message_secret is not None:
        message.message_context_info.message_secret = value.message_secret
    body = message.poll_update_message
    body.poll_key.remote_jid = value.group
    body.poll_key.from_me = value.creator is None
    body.poll_key.id = value.poll_id
    if value.creator is not None:
        body.poll_key.participant = value.creator
    body.vote.payload = value.ciphertext
    body.vote.iv = value.iv
    body.metadata.question_hash = value.question_hash
    if value.last_edit_stanza_id is not None:
        body.metadata.last_edit_stanza_id = value.last_edit_stanza_id
    body.sender_timestamp_ms = value.sender_timestamp_ms
    return message.SerializeToString()


def encode_vote(original, values, *, group, poll_id, author, iv, sender_timestamp_ms,
                message_secret=None, voter=None, last_edit_stanza_id=None):
    _reference(group, poll_id)
    voter = author if voter is None else voter
    foreign = author != voter
    _vote_timing(iv, sender_timestamp_ms)
    _check_vote_secret(message_secret)
    if last_edit_stanza_id is not None:
        _poll_id(last_edit_stanza_id)
    return _wire_vote(PollVote(group, poll_id, sender_timestamp_ms, _hash(original.question), iv,
                               _encrypt_selection(original, values, poll_id, author, voter, iv), message_secret,
                               author if foreign else None, last_edit_stanza_id))


def _vote_timing(iv, sender_timestamp_ms):
    if (not isinstance(iv, bytes) or len(iv) != 12 or type(sender_timestamp_ms) is not int
            or not 0 < sender_timestamp_ms < (1 << 63)):
        raise ValueError("Expected a 12-byte vote IV and positive sender timestamp")


def _encrypt_selection(original, values, poll_id, creator, voter, iv):
    selected = selection(original, values)
    plaintext = _Selection(selected_options=[_hash(option) for option in selected]).SerializeToString()
    box, aad = _cipher(original, poll_id, creator, voter)
    return box.encrypt(iv, plaintext, aad)


def encode_direct_vote(original, values, *, remote_jid, poll_id, creator, voter, iv, sender_timestamp_ms,
                       last_edit_stanza_id=None):
    _direct_reference(remote_jid, poll_id)
    _vote_timing(iv, sender_timestamp_ms)
    message = payload.Message()
    body = message.poll_update_message
    body.poll_key.remote_jid, body.poll_key.id = remote_jid, poll_id
    body.poll_key.from_me = creator == voter
    body.vote.payload = _encrypt_selection(original, values, poll_id, creator, voter, iv)
    body.vote.iv = iv
    body.metadata.question_hash = _hash(original.question)
    if last_edit_stanza_id is not None:
        _poll_id(last_edit_stanza_id)
        body.metadata.last_edit_stanza_id = last_edit_stanza_id
    body.sender_timestamp_ms = sender_timestamp_ms
    return message.SerializeToString()


def decode_direct_vote(raw):
    message, names = _parse(raw)
    if names not in (("poll_update_message",), ("message_context_info", "poll_update_message")):
        raise ValueError("Unsupported direct poll vote branch")
    body = message.poll_update_message
    before = body.SerializeToString()
    body.DiscardUnknownFields()
    key = body.poll_key
    _direct_reference(key.remote_jid, key.id)
    _vote_timing(body.vote.iv, body.sender_timestamp_ms)
    if (body.SerializeToString() != before or not key.HasField("from_me")
            or len(body.vote.payload) < 16 or len(body.metadata.question_hash) != 32):
        raise ValueError("Invalid direct poll vote")
    participant = _address(key.participant, "lid") if key.HasField("participant") else None
    return DirectPollVote(key.remote_jid, key.id, key.from_me, body.sender_timestamp_ms,
                          body.metadata.question_hash, body.vote.iv, body.vote.payload, participant, _vote_edit(body))


def _check_vote_secret(secret):
    if secret is not None and (not isinstance(secret, bytes) or len(secret) != 32):
        raise ValueError("A supplied vote message secret must contain 32 bytes")


def _vote_edit(body):
    if body.metadata.HasField("last_edit_stanza_id"):
        id = body.metadata.last_edit_stanza_id
        _poll_id(id)
        return id
    return None


def decode_vote(raw, *, official_voter=None):
    message, names = _parse(raw)
    if names not in (("poll_update_message",), ("message_context_info", "poll_update_message")):
        raise ValueError("Unsupported poll vote branch")
    body = message.poll_update_message
    key = body.poll_key
    _reference(key.remote_jid, key.id)
    if (not key.HasField("from_me") or len(body.vote.iv) != 12 or len(body.vote.payload) < 16
            or len(body.metadata.question_hash) != 32 or not 0 < body.sender_timestamp_ms < (1 << 63)):
        raise ValueError("Expected the sampled poll vote format")
    creator = None if key.from_me else _address(key.participant, "lid")
    secret = message.message_context_info.message_secret if message.HasField("message_context_info") else None
    _check_vote_secret(secret)
    result = PollVote(key.remote_jid, key.id, body.sender_timestamp_ms, body.metadata.question_hash,
                      body.vote.iv, body.vote.payload, secret, creator, _vote_edit(body))
    if official_voter is not None and key.from_me and key.HasField("participant"):
        # Official Web can name the creator explicitly on their own vote.
        if _address(key.participant, "lid") != official_voter:
            raise ValueError("Own poll vote names a different creator")
        key.ClearField("participant")
        raw = message.SerializeToString()
    if _wire_vote(result) != raw:
        raise ValueError("Unexpected ordinary vote fields")
    return result


def open_vote(original, vote, *, voter):
    _reference(vote.group, vote.poll_id)
    if vote.creator == voter:
        raise ValueError("Foreign poll key cannot name the authenticated voter as creator")
    return _open_selection(original, vote, vote.creator or voter, voter)


def open_direct_vote(original, vote, *, creator, voter):
    _direct_reference(vote.remote_jid, vote.poll_id)
    if vote.from_me != (creator == voter) or (vote.participant is not None and vote.participant != creator):
        raise ValueError("The direct poll key does not match the authenticated creator")
    return _open_selection(original, vote, creator, voter)


def _open_selection(original, vote, creator, voter):
    if vote.question_hash != _hash(original.question):
        raise ValueError("Vote metadata does not match the original question")
    box, aad = _cipher(original, vote.poll_id, creator, voter)
    selected = _Selection()
    try:
        raw = box.decrypt(vote.iv, vote.ciphertext, aad)
        selected.ParseFromString(raw)
    except (InvalidTag, DecodeError) as error:
        raise ValueError("Invalid poll vote encryption or plaintext") from error
    hashes_by_option = {_hash(option): option for option in original.options}
    try:
        values = selection(original, [hashes_by_option[digest] for digest in selected.selected_options])
    except KeyError as error:
        raise ValueError("Vote contains an unknown option hash") from error
    if _Selection(selected_options=[_hash(option) for option in values]).SerializeToString() != raw:
        raise ValueError("Unexpected poll vote plaintext fields")
    return values


__all__ = [
    "DirectPollVote", "PollCreation", "PollVote", "creation", "decode_creation", "decode_direct_vote", "decode_vote",
    "POLL_EDIT_SECRET_TYPE", "edit_key", "edit_plaintext", "encode_creation", "encode_direct_vote", "encode_edit",
    "encode_vote", "open_direct_vote", "open_edit", "open_vote", "selection",
]
