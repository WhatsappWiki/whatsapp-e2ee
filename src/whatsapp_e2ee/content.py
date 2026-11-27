"""Typed business-payload codecs, independent of transport and policy.

Schema recovery establishes field layout, not which envelope a client emits for
an action. No function selects recipients, timestamps, keys, or stanza options.
DecodedContent.raw retains the exact input, including unknown fields, ordering
and duplicate encodings. Builders serialize supplied fields using protobuf.
"""

import os
from dataclasses import dataclass, replace

from whatsapp_e2ee import payload

PROTOCOL_REVOKE = 0
PROTOCOL_MESSAGE_EDIT = 14
PIN_FOR_ALL = 1
UNPIN_FOR_ALL = 2


@dataclass(frozen=True)
class ContentKey:
    remote_jid: str | None = None
    from_me: bool | None = None
    id: str | None = None
    participant: str | None = None


@dataclass(frozen=True)
class MediaDomainInfo:
    media_key_domain: int | None = None
    e2ee_media_key: bytes | None = None
    raw: bytes = b""


@dataclass(frozen=True)
class Context:
    stanza_id: str | None = None
    participant: str | None = None
    quoted_message: bytes | None = None
    remote_jid: str | None = None
    mentioned_jid: tuple[str, ...] = ()
    forwarding_score: int | None = None
    is_forwarded: bool | None = None
    raw: bytes = b""
    entry_point_conversion_source: str | None = None
    entry_point_conversion_app: str | None = None
    entry_point_conversion_delay_seconds: int | None = None
    quoted_type: int | None = None
    forward_origin: int | None = None
    media_domain_info: MediaDomainInfo | None = None
    non_jid_mentions: int | None = None
    expiration: int | None = None
    ephemeral_setting_timestamp: int | None = None


@dataclass(frozen=True)
class TextOptions:
    preview_type: int | None = None
    invite_link_group_type_v2: int | None = None


@dataclass(frozen=True)
class DeviceListMetadata:
    sender_key_hash: bytes | None = None
    sender_timestamp: int | None = None
    sender_key_indexes: tuple[int, ...] = ()
    sender_account_type: int | None = None
    receiver_account_type: int | None = None
    recipient_key_hash: bytes | None = None
    recipient_timestamp: int | None = None
    recipient_key_indexes: tuple[int, ...] = ()
    raw: bytes = b""


@dataclass(frozen=True)
class MessageMetadata:
    device_list_metadata: DeviceListMetadata | None = None
    device_list_metadata_version: int | None = None
    message_secret: bytes | None = None
    padding_bytes: bytes | None = None
    message_add_on_duration_in_secs: int | None = None
    raw: bytes = b""
    message_add_on_expiry_type: int | None = None


def fresh_message_metadata(base=None, *, random_bytes=os.urandom):
    """Generate a new owned message's secret once, before freezing its outbox.

    Native 6Xy.A1a allocates 32 bytes and calls 1oB.A00().nextBytes.
    Device-list metadata/reporting sources are separate optional producers.
    """
    if base is not None and not isinstance(base, MessageMetadata):
        raise TypeError("Expected MessageMetadata")
    value = base or MessageMetadata()
    if value.message_secret is not None:
        if not isinstance(value.message_secret, bytes) or len(value.message_secret) != 32:
            raise ValueError("Message secret must contain 32 bytes")
        return value
    secret = random_bytes(32)
    if not isinstance(secret, bytes) or len(secret) != 32:
        raise ValueError("Secret source must return exactly 32 bytes")
    return replace(value, message_secret=secret)


@dataclass(frozen=True)
class Reaction:
    key: ContentKey | None = None
    text: str | None = None
    grouping_key: str | None = None
    sender_timestamp_ms: int | None = None


@dataclass(frozen=True)
class EncryptedReaction:
    key: ContentKey | None = None
    enc_payload: bytes | None = None
    enc_iv: bytes | None = None


@dataclass(frozen=True)
class Protocol:
    key: ContentKey | None = None
    type: int | None = None
    edited_message: bytes | None = None
    timestamp_ms: int | None = None
    ephemeral_expiration: int | None = None
    ephemeral_setting_timestamp: int | None = None


@dataclass(frozen=True)
class SecretEncrypted:
    key: ContentKey | None = None
    enc_payload: bytes | None = None
    enc_iv: bytes | None = None
    secret_enc_type: int | None = None


@dataclass(frozen=True)
class Pin:
    key: ContentKey | None = None
    type: int | None = None
    sender_timestamp_ms: int | None = None


@dataclass(frozen=True)
class KeepInChat:
    key: ContentKey | None = None
    keep_type: int | None = None
    timestamp_ms: int | None = None


@dataclass(frozen=True)
class Contact:
    display_name: str | None = None
    vcard: str | None = None
    is_self_contact: bool | None = None
    context: Context | None = None


@dataclass(frozen=True)
class Contacts:
    contacts: tuple[Contact, ...] = ()
    display_name: str | None = None
    context: Context | None = None


@dataclass(frozen=True)
class Location:
    degrees_latitude: float | None = None
    degrees_longitude: float | None = None
    name: str | None = None
    address: str | None = None
    url: str | None = None
    is_live: bool | None = None
    accuracy_in_meters: int | None = None
    speed_in_mps: float | None = None
    degrees_clockwise_from_magnetic_north: int | None = None
    comment: str | None = None
    jpeg_thumbnail: bytes | None = None
    context: Context | None = None


@dataclass(frozen=True)
class DecodedContent:
    kind: str
    raw: bytes
    known_fields: tuple[str, ...]
    has_unknown_fields: bool
    text: str | None = None
    context: Context | None = None
    control: Reaction | Protocol | Pin | KeepInChat | SecretEncrypted | None = None
    contact: Contact | None = None
    contacts: Contacts | None = None
    location: Location | None = None
    inner: "DecodedContent | None" = None
    destination_jid: str | None = None
    text_options: TextOptions | None = None
    metadata: MessageMetadata | None = None


def _value(message, name):
    return getattr(message, name) if message.HasField(name) else None


def _key(message):
    if not message.HasField("key"):
        return None
    return ContentKey(**{name: _value(message.key, name)
                         for name in ContentKey.__dataclass_fields__})


def _context(message):
    if not message.HasField("context_info"):
        return None
    value = message.context_info
    return Context(
        stanza_id=_value(value, "stanza_id"),
        participant=_value(value, "participant"),
        quoted_message=value.quoted_message.SerializeToString()
        if value.HasField("quoted_message") else None,
        remote_jid=_value(value, "remote_jid"),
        mentioned_jid=tuple(value.mentioned_jid),
        forwarding_score=_value(value, "forwarding_score"),
        is_forwarded=_value(value, "is_forwarded"),
        raw=value.SerializeToString(),
        entry_point_conversion_source=_value(value, "entry_point_conversion_source"),
        entry_point_conversion_app=_value(value, "entry_point_conversion_app"),
        entry_point_conversion_delay_seconds=_value(value, "entry_point_conversion_delay_seconds"),
        quoted_type=_value(value, "quoted_type"),
        forward_origin=_value(value, "forward_origin"),
        non_jid_mentions=_value(value, "non_jid_mentions"),
        expiration=_value(value, "expiration"),
        ephemeral_setting_timestamp=_value(value, "ephemeral_setting_timestamp"),
        media_domain_info=MediaDomainInfo(
            _value(value.media_domain_info, "media_key_domain"),
            _value(value.media_domain_info, "e2ee_media_key"),
            value.media_domain_info.SerializeToString(),
        ) if value.HasField("media_domain_info") else None,
    )


def _metadata(message):
    if not message.HasField("message_context_info"):
        return None
    value = message.message_context_info
    device = None
    if value.HasField("device_list_metadata"):
        source = value.device_list_metadata
        device = DeviceListMetadata(**{
            name: tuple(getattr(source, name)) if name.endswith("_indexes")
            else _value(source, name)
            for name in DeviceListMetadata.__dataclass_fields__ if name != "raw"
        }, raw=source.SerializeToString())
    return MessageMetadata(**{
        name: _value(value, name)
        for name in MessageMetadata.__dataclass_fields__
        if name not in ("raw", "device_list_metadata")
    }, device_list_metadata=device, raw=value.SerializeToString())


def _contact(value):
    return Contact(_value(value, "display_name"), _value(value, "vcard"),
                   _value(value, "is_self_contact"), _context(value))


def decode(raw, *, max_bytes=1048576, max_depth=8):
    """Decode without granting authenticity, authorization or delivery status.

    Missing scalar fields remain None, including explicit-default distinctions.
    Mixed payloads remain mixed; no precedence silently drops another body.
    DeviceSent and edited wrappers remain explicit and do not confer trust.
    """
    if not isinstance(raw, bytes):
        raise TypeError("Business payload must be bytes")
    if type(max_bytes) is not int or max_bytes < 0 or len(raw) > max_bytes:
        raise ValueError("Business payload exceeds the requested byte limit")
    if type(max_depth) is not int or not 0 <= max_depth <= 64:
        raise ValueError("Payload nesting limit must be 0..64")

    def visit(data, depth):
        if depth > max_depth:
            raise ValueError("Business payload nesting limit exceeded")
        message = payload.unwrap_captioned_document(payload.parse(data))
        fields = tuple(field.name for field, _ in message.ListFields()
                       if field.name != "message_context_info")
        clean = payload.Message()
        clean.CopyFrom(message)
        original = message.SerializeToString()
        clean.DiscardUnknownFields()
        unknown = original != clean.SerializeToString()
        base = dict(raw=data, known_fields=fields, has_unknown_fields=unknown,
                    metadata=_metadata(message))
        if len(fields) != 1:
            return DecodedContent("mixed" if fields else "unsupported", **base)
        name = fields[0]
        value = getattr(message, name)
        if name == "conversation":
            return DecodedContent("text", text=value, **base)
        if name == "extended_text_message":
            return DecodedContent("extended_text", text=_value(value, "text"),
                                  context=_context(value), text_options=TextOptions(
                                      _value(value, "preview_type"),
                                      _value(value, "invite_link_group_type_v2")), **base)
        if name == "reaction_message":
            control = Reaction(_key(value), _value(value, "text"),
                               _value(value, "grouping_key"),
                               _value(value, "sender_timestamp_ms"))
            return DecodedContent("reaction", control=control, **base)
        if name == "enc_reaction_message":
            target = value.target_message_key
            key = ContentKey(**{field: _value(target, field)
                                for field in ContentKey.__dataclass_fields__}) if value.HasField(
                                    "target_message_key") else None
            return DecodedContent("encrypted_reaction", control=EncryptedReaction(
                key, _value(value, "enc_payload"), _value(value, "enc_iv")), **base)
        if name == "protocol_message":
            inner = value.edited_message.SerializeToString() if value.HasField(
                "edited_message") else None
            control = Protocol(_key(value), _value(value, "type"), inner,
                               _value(value, "timestamp_ms"),
                               _value(value, "ephemeral_expiration"),
                               _value(value, "ephemeral_setting_timestamp"))
            return DecodedContent("protocol", control=control,
                                  inner=visit(inner, depth + 1) if inner is not None else None,
                                  **base)
        if name == "secret_encrypted_message":
            key = value.target_message_key
            target = ContentKey(**{field: _value(key, field)
                                  for field in ContentKey.__dataclass_fields__}) if value.HasField(
                                      "target_message_key") else None
            return DecodedContent("secret_encrypted", control=SecretEncrypted(
                target, _value(value, "enc_payload"), _value(value, "enc_iv"),
                _value(value, "secret_enc_type")), **base)
        if name == "pin_in_chat_message":
            return DecodedContent("pin", control=Pin(
                _key(value), _value(value, "type"), _value(value, "sender_timestamp_ms")),
                **base)
        if name == "keep_in_chat_message":
            return DecodedContent("keep_in_chat", control=KeepInChat(
                _key(value), _value(value, "keep_type"), _value(value, "timestamp_ms")),
                **base)
        if name in ("device_sent_message", "edited_message"):
            inner = visit(value.message.SerializeToString(), depth + 1) if value.HasField(
                "message") else None
            return DecodedContent(
                "device_sent" if name == "device_sent_message" else "edited_wrapper",
                inner=inner,
                destination_jid=_value(value, "destination_jid")
                if name == "device_sent_message" else None,
                **base,
            )
        if name == "contact_message":
            contact = _contact(value)
            return DecodedContent("contact", contact=contact, context=contact.context, **base)
        if name == "contacts_array_message":
            contacts = Contacts(tuple(_contact(c) for c in value.contacts),
                                _value(value, "display_name"), _context(value))
            return DecodedContent("contacts", contacts=contacts, context=contacts.context, **base)
        if name == "location_message":
            location = Location(**{
                field: _value(value, field) for field in Location.__dataclass_fields__
                if field != "context"
            }, context=_context(value))
            return DecodedContent("location", location=location, context=location.context, **base)
        context = _context(value) if hasattr(value, "DESCRIPTOR") and (
            "context_info" in value.DESCRIPTOR.fields_by_name) else None
        return DecodedContent(name, context=context, **base)

    return visit(raw, 0)


def _set(message, field, value):
    if value is None:
        message.ClearField(field)
        return
    descriptor = message.DESCRIPTOR.fields_by_name[field]
    if descriptor.type == descriptor.TYPE_BOOL:
        if type(value) is not bool:
            raise TypeError(field + " must be bool or None")
    elif descriptor.type in (
        descriptor.TYPE_INT32, descriptor.TYPE_INT64, descriptor.TYPE_UINT32,
        descriptor.TYPE_UINT64, descriptor.TYPE_ENUM,
    ) and type(value) is not int:
        raise TypeError(field + " must be int or None")
    setattr(message, field, value)


def _write_key(message, key):
    if key is None:
        return
    if not isinstance(key, ContentKey):
        raise TypeError("Expected a ContentKey")
    # Preserve an explicitly present empty nested message.
    message.key.SetInParent()
    for field in ContentKey.__dataclass_fields__:
        _set(message.key, field, getattr(key, field))


def _write_context(message, context):
    if context is None:
        return
    if not isinstance(context, Context):
        raise TypeError("Expected a Context")
    value = message.context_info
    value.ParseFromString(context.raw)
    value.SetInParent()
    for field in ("stanza_id", "participant", "remote_jid", "forwarding_score", "is_forwarded",
                  "entry_point_conversion_source", "entry_point_conversion_app",
                  "entry_point_conversion_delay_seconds", "quoted_type", "forward_origin",
                  "non_jid_mentions"):
        _set(value, field, getattr(context, field))
    for field in ("expiration", "ephemeral_setting_timestamp"):
        if getattr(context, field) is not None:
            _set(value, field, getattr(context, field))
    value.ClearField("quoted_message")
    if context.quoted_message is not None:
        value.quoted_message.CopyFrom(payload.parse(context.quoted_message))
    value.ClearField("mentioned_jid")
    value.mentioned_jid.extend(context.mentioned_jid)
    value.ClearField("media_domain_info")
    if context.media_domain_info is not None:
        domain = context.media_domain_info
        if not isinstance(domain, MediaDomainInfo):
            raise TypeError("Expected MediaDomainInfo")
        value.media_domain_info.ParseFromString(domain.raw)
        value.media_domain_info.SetInParent()
        _set(value.media_domain_info, "media_key_domain", domain.media_key_domain)
        _set(value.media_domain_info, "e2ee_media_key", domain.e2ee_media_key)


def encode_text(text, *, context=None, extended=False, text_options=None):
    if not isinstance(text, str):
        raise TypeError("Text must be a string")
    if (context is not None or text_options is not None) and not extended:
        raise ValueError("Context requires explicit extended text encoding")
    message = payload.Message()
    if extended:
        message.extended_text_message.text = text
        _write_context(message.extended_text_message, context)
        if text_options is not None:
            if not isinstance(text_options, TextOptions):
                raise TypeError("Expected TextOptions")
            for field in TextOptions.__dataclass_fields__:
                _set(message.extended_text_message, field, getattr(text_options, field))
    else:
        message.conversation = text
    return message.SerializeToString()


def with_metadata(raw, metadata):
    """Assemble supplied metadata; this does not generate its source values.

    A caller forwarding decoded metadata reuses its captured bytes/values. New
    sends must supply their own device state and message-secret producer.
    """
    if not isinstance(metadata, MessageMetadata):
        raise TypeError("Expected MessageMetadata")
    message = payload.parse(raw)
    value = message.message_context_info
    value.ParseFromString(metadata.raw)
    value.SetInParent()
    for field in MessageMetadata.__dataclass_fields__:
        if field not in ("raw", "device_list_metadata"):
            _set(value, field, getattr(metadata, field))
    value.ClearField("device_list_metadata")
    device = metadata.device_list_metadata
    if device is not None:
        if not isinstance(device, DeviceListMetadata):
            raise TypeError("Expected DeviceListMetadata")
        target = value.device_list_metadata
        target.ParseFromString(device.raw)
        target.SetInParent()
        for field in DeviceListMetadata.__dataclass_fields__:
            if field == "raw":
                continue
            source = getattr(device, field)
            if field.endswith("_indexes"):
                target.ClearField(field)
                if any(type(index) is not int for index in source):
                    raise TypeError(field + " must contain integers")
                getattr(target, field).extend(source)
            else:
                _set(target, field, source)
    return message.SerializeToString()


def encode_reaction(reaction):
    if not isinstance(reaction, Reaction):
        raise TypeError("Expected a Reaction")
    message = payload.Message()
    value = message.reaction_message
    value.SetInParent()
    _write_key(value, reaction.key)
    for field in ("text", "grouping_key", "sender_timestamp_ms"):
        _set(value, field, getattr(reaction, field))
    return message.SerializeToString()


def encode_encrypted_reaction(reaction):
    if not isinstance(reaction, EncryptedReaction) or not isinstance(reaction.key, ContentKey):
        raise TypeError("Expected an encrypted reaction with a ContentKey")
    message = payload.Message()
    value = message.enc_reaction_message
    value.target_message_key.SetInParent()
    for field in ContentKey.__dataclass_fields__:
        _set(value.target_message_key, field, getattr(reaction.key, field))
    _set(value, "enc_payload", reaction.enc_payload)
    _set(value, "enc_iv", reaction.enc_iv)
    return message.SerializeToString()


def encode_protocol(protocol):
    if not isinstance(protocol, Protocol):
        raise TypeError("Expected a Protocol")
    message = payload.Message()
    value = message.protocol_message
    value.SetInParent()
    _write_key(value, protocol.key)
    for field in ("type", "timestamp_ms", "ephemeral_expiration", "ephemeral_setting_timestamp"):
        _set(value, field, getattr(protocol, field))
    if protocol.edited_message is not None:
        value.edited_message.CopyFrom(payload.parse(protocol.edited_message))
    return message.SerializeToString()


def encode_pin(pin):
    if not isinstance(pin, Pin):
        raise TypeError("Expected a Pin")
    message = payload.Message()
    value = message.pin_in_chat_message
    value.SetInParent()
    _write_key(value, pin.key)
    for field in ("type", "sender_timestamp_ms"):
        _set(value, field, getattr(pin, field))
    return message.SerializeToString()


def encode_secret_encrypted(control):
    if not isinstance(control, SecretEncrypted):
        raise TypeError("Expected SecretEncrypted")
    message = payload.Message()
    value = message.secret_encrypted_message
    value.SetInParent()
    if control.key is not None:
        if not isinstance(control.key, ContentKey):
            raise TypeError("Expected a ContentKey")
        value.target_message_key.SetInParent()
        for field in ContentKey.__dataclass_fields__:
            _set(value.target_message_key, field, getattr(control.key, field))
    for field in ("enc_payload", "enc_iv", "secret_enc_type"):
        _set(value, field, getattr(control, field))
    return message.SerializeToString()


def encode_edited_wrapper(raw):
    """Build the schema's wrapper; caller must establish its actual protocol use."""
    message = payload.Message()
    message.edited_message.message.CopyFrom(payload.parse(raw))
    return message.SerializeToString()


def _write_contact(value, contact):
    if not isinstance(contact, Contact):
        raise TypeError("Expected a Contact")
    value.SetInParent()
    for field in ("display_name", "vcard", "is_self_contact"):
        _set(value, field, getattr(contact, field))
    _write_context(value, contact.context)


def encode_contact(contact):
    message = payload.Message()
    _write_contact(message.contact_message, contact)
    return message.SerializeToString()


def encode_contacts(contacts):
    if not isinstance(contacts, Contacts):
        raise TypeError("Expected Contacts")
    message = payload.Message()
    value = message.contacts_array_message
    value.SetInParent()
    _set(value, "display_name", contacts.display_name)
    for contact in contacts.contacts:
        _write_contact(value.contacts.add(), contact)
    _write_context(value, contacts.context)
    return message.SerializeToString()


def encode_location(location):
    if not isinstance(location, Location):
        raise TypeError("Expected a Location")
    message = payload.Message()
    value = message.location_message
    value.SetInParent()
    for field in Location.__dataclass_fields__:
        if field != "context":
            _set(value, field, getattr(location, field))
    _write_context(value, location.context)
    return message.SerializeToString()


__all__ = [
    "PROTOCOL_REVOKE", "PROTOCOL_MESSAGE_EDIT", "PIN_FOR_ALL", "UNPIN_FOR_ALL",
    "ContentKey", "Context", "MediaDomainInfo", "Reaction", "Protocol", "Pin", "KeepInChat", "Contact", "Contacts",
    "SecretEncrypted", "encode_secret_encrypted", "EncryptedReaction", "encode_encrypted_reaction",
    "Location", "TextOptions", "DeviceListMetadata", "MessageMetadata", "DecodedContent",
    "decode", "encode_text", "with_metadata", "fresh_message_metadata", "encode_reaction",
    "encode_protocol", "encode_pin", "encode_edited_wrapper", "encode_contact",
    "encode_contacts", "encode_location",
]
