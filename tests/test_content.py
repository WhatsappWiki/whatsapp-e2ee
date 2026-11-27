"""Independent synthetic wire vectors for recovered business schemas.

These tests validate schema/codec behavior, not actual native sends or server
acceptance. Runtime capture fixtures belong to the separate compatibility gate.
"""

import struct

import pytest
from google.protobuf.message import DecodeError

from whatsapp_e2ee import payload
from whatsapp_e2ee.content import (
    PIN_FOR_ALL,
    PROTOCOL_MESSAGE_EDIT,
    Contact,
    Contacts,
    ContentKey,
    Context,
    DeviceListMetadata,
    Location,
    MessageMetadata,
    Pin,
    Protocol,
    Reaction,
    SecretEncrypted,
    TextOptions,
    decode,
    encode_contact,
    encode_contacts,
    encode_edited_wrapper,
    encode_location,
    encode_pin,
    encode_protocol,
    encode_reaction,
    encode_secret_encrypted,
    encode_text,
    fresh_message_metadata,
    with_metadata,
)


def varint(number):
    result = bytearray()
    while number > 127:
        result.append((number & 127) | 128)
        number >>= 7
    result.append(number)
    return bytes(result)


def field(number, value):
    if isinstance(value, str):
        value = value.encode()
    return varint(number * 8 + 2) + varint(len(value)) + value


def integer(number, value):
    return varint(number * 8) + varint(value & ((1 << 64) - 1))


KEY = ContentKey("123@g.us", False, "ORIGINAL", "456:2@s.whatsapp.net")
KEY_WIRE = (field(1, KEY.remote_jid) + integer(2, 0) + field(3, KEY.id)
            + field(4, KEY.participant))


def test_full_key_reaction_uses_recovered_fields_and_preserves_unicode():
    raw = field(46, field(1, KEY_WIRE) + field(2, "👩🏽‍💻")
                + field(3, "group") + integer(4, 1760000000123))
    value = Reaction(KEY, "👩🏽‍💻", "group", 1760000000123)
    assert encode_reaction(value) == raw
    decoded = decode(raw)
    assert decoded.kind == "reaction"
    assert decoded.control == value
    assert decoded.raw == raw
    assert not decoded.has_unknown_fields


def test_reaction_removal_wire_empty_string_is_distinct_from_missing_text():
    explicit = encode_reaction(Reaction(KEY, ""))
    absent = encode_reaction(Reaction(KEY))
    assert explicit == field(46, field(1, KEY_WIRE) + field(2, b""))
    assert absent == field(46, field(1, KEY_WIRE))
    assert decode(explicit).control.text == ""
    assert decode(absent).control.text is None


@pytest.mark.parametrize("key", [None, ContentKey(), ContentKey(from_me=False),
                               ContentKey(from_me=True), KEY])
def test_key_presence_is_preserved(key):
    decoded = decode(encode_reaction(Reaction(key)))
    assert decoded.control.key == key


def test_protocol_edit_and_edited_wrapper_are_different_explicit_encodings():
    replacement = field(1, "edited")
    raw = field(12, field(1, KEY_WIRE) + integer(2, 14)
                + field(14, replacement) + integer(15, 1760000000999))
    value = Protocol(KEY, PROTOCOL_MESSAGE_EDIT, replacement, 1760000000999)
    assert encode_protocol(value) == raw
    decoded = decode(raw)
    assert decoded.kind == "protocol"
    assert decoded.control == value
    assert decoded.inner.text == "edited"
    wrapper = field(58, field(1, replacement))
    assert encode_edited_wrapper(replacement) == wrapper
    assert decode(wrapper).kind == "edited_wrapper"
    assert decode(wrapper).inner.text == "edited"
    assert raw != wrapper


def test_revoke_default_enum_presence_is_not_inferred():
    explicit = encode_protocol(Protocol(KEY, 0))
    absent = encode_protocol(Protocol(KEY))
    assert explicit == field(12, field(1, KEY_WIRE) + integer(2, 0))
    assert decode(explicit).control.type == 0
    assert decode(absent).control.type is None
    assert explicit != absent


def test_unknown_protocol_enum_survives_without_becoming_revoke():
    # 1 is absent from the inspected native enum's forNumber table.
    raw = field(12, field(1, KEY_WIRE) + integer(2, 1))
    decoded = decode(raw)
    assert decoded.control.type is None
    assert decoded.has_unknown_fields
    assert decoded.raw == raw
    assert payload.parse(raw).SerializeToString() == raw


@pytest.mark.parametrize("type_", [1, 2])
def test_pin_and_unpin_have_recovered_field_layout(type_):
    value = Pin(KEY, type_, 1760000000000)
    raw = field(63, field(1, KEY_WIRE) + integer(2, type_) + integer(3, 1760000000000))
    assert encode_pin(value) == raw
    assert decode(raw).control == value


def test_protocol_expiration_and_setting_timestamp_are_distinct_fields():
    value = Protocol(type=3, ephemeral_expiration=86400, ephemeral_setting_timestamp=1760000000)
    raw = field(12, integer(2, 3) + integer(4, 86400) + integer(5, 1760000000))
    assert encode_protocol(value) == raw
    assert decode(raw).control == value


def test_quote_mentions_forwarding_and_false_presence():
    quote = field(1, "quoted")
    context_wire = (field(1, "SOURCE") + field(2, "456@s.whatsapp.net") + field(3, quote)
                    + field(4, "123@g.us") + field(15, "789@lid")
                    + integer(21, 0) + integer(22, 0))
    context = Context("SOURCE", "456@s.whatsapp.net", quote, "123@g.us",
                      ("789@lid",), 0, False)
    raw = field(6, field(1, "reply") + field(17, context_wire))
    assert encode_text("reply", context=context, extended=True) == raw
    decoded = decode(raw)
    assert decoded.text == "reply"
    assert decoded.context.quoted_message == quote
    assert decoded.context.mentioned_jid == ("789@lid",)
    assert decoded.context.forwarding_score == 0
    assert decoded.context.is_forwarded is False


def test_unknown_context_metadata_survives_build_from_decoded_context():
    unknown = field(999, b"future-context")
    raw = field(6, field(1, "reply") + field(17, field(1, "SOURCE") + unknown))
    context = decode(raw).context
    assert encode_text("reply", context=context, extended=True) == raw
    assert decode(raw).has_unknown_fields


def test_contact_and_contact_array_independent_wire():
    contact = Contact("Alice", "BEGIN:VCARD\r\nFN:Alice\r\nEND:VCARD", False)
    contact_raw = field(1, contact.display_name) + field(16, contact.vcard) + integer(18, 0)
    assert encode_contact(contact) == field(4, contact_raw)
    assert decode(field(4, contact_raw)).contact == contact
    contacts = Contacts((contact, Contact(display_name="Bob")), "People")
    raw = field(13, field(1, "People") + field(2, contact_raw) + field(2, field(1, "Bob")))
    assert encode_contacts(contacts) == raw
    assert decode(raw).contacts == contacts


def test_location_double_float_unsigned_and_context_fields():
    location = Location(degrees_latitude=-33.5, degrees_longitude=151.25,
                        name="Place", address="Address", url="https://example.test/",
                        is_live=False, accuracy_in_meters=12, speed_in_mps=1.25,
                        degrees_clockwise_from_magnetic_north=90, comment="Meet",
                        jpeg_thumbnail=b"thumb")
    body = (varint(1 * 8 + 1) + struct.pack("<d", -33.5)
            + varint(2 * 8 + 1) + struct.pack("<d", 151.25)
            + field(3, "Place") + field(4, "Address") + field(5, "https://example.test/")
            + integer(6, 0) + integer(7, 12) + varint(8 * 8 + 5)
            + struct.pack("<f", 1.25) + integer(9, 90) + field(11, "Meet")
            + field(16, b"thumb"))
    assert encode_location(location) == field(5, body)
    assert decode(field(5, body)).location == location


def test_device_sent_wrapper_is_explicit_and_does_not_grant_authenticity():
    raw = payload.device_sent("123@s.whatsapp.net", encode_text("own copy"))
    decoded = decode(raw)
    assert decoded.kind == "device_sent"
    assert decoded.destination_jid == "123@s.whatsapp.net"
    assert decoded.inner.text == "own copy"
    assert not hasattr(decoded, "authenticated")


def test_mixed_body_not_silently_reduced_to_text():
    raw = encode_text("text") + encode_reaction(Reaction(KEY, "👍"))
    decoded = decode(raw)
    assert decoded.kind == "mixed"
    assert decoded.text is None
    assert decoded.control is None
    assert decoded.raw == raw


def test_exact_outer_raw_preserves_duplicate_order_and_unknown_group():
    # Duplicate known text fields project to last-wins while the input is kept.
    raw = field(1, "first") + field(999, b"unknown") + field(1, "last")
    decoded = decode(raw)
    assert decoded.text == "last"
    assert decoded.raw == raw
    assert decoded.has_unknown_fields
    group = varint(700 * 8 + 3) + field(1, b"x") + varint(700 * 8 + 4)
    assert decode(raw + group).raw == raw + group
    assert decode(raw + group).has_unknown_fields


def test_empty_nested_values_and_unsupported_payload_are_not_text():
    assert decode(b"").kind == "unsupported"
    assert decode(field(999, b"unknown")).kind == "unsupported"
    assert decode(encode_reaction(Reaction())).control == Reaction()
    assert decode(encode_edited_wrapper(b"")).inner.kind == "unsupported"


@pytest.mark.parametrize("raw", [b"\x80", b"\x0a\x03x", b"\x00", b"\x0f"])
def test_malformed_wire_rejected_by_protobuf(raw):
    with pytest.raises(DecodeError):
        decode(raw)


def test_limits_are_bounded_and_do_not_mutate_input():
    raw = encode_text("x")
    with pytest.raises(ValueError, match="byte limit"):
        decode(raw, max_bytes=1)
    nested = encode_edited_wrapper(encode_edited_wrapper(raw))
    with pytest.raises(ValueError, match="nesting"):
        decode(nested, max_depth=1)
    assert decode(nested, max_depth=2).inner.inner.text == "x"


@pytest.mark.parametrize("value", [True, 1.0, "1"])
def test_integer_controls_do_not_accept_bool_or_coercions(value):
    with pytest.raises(TypeError):
        encode_pin(Pin(KEY, value))
    with pytest.raises(TypeError):
        encode_reaction(Reaction(KEY, sender_timestamp_ms=value))


def test_invalid_enum_and_unsigned_values_are_rejected():
    with pytest.raises(ValueError):
        encode_pin(Pin(KEY, 9))
    with pytest.raises(ValueError):
        encode_protocol(Protocol(type=1))
    with pytest.raises(ValueError):
        encode_protocol(Protocol(ephemeral_expiration=-1))


def test_text_requires_explicit_structural_choice():
    with pytest.raises(ValueError, match="explicit extended"):
        encode_text("reply", context=Context())
    with pytest.raises(TypeError):
        encode_text(b"text")
    with pytest.raises(TypeError):
        decode(bytearray(encode_text("x")))
    assert encode_text("") == field(1, b"")
    assert decode(encode_text("", extended=True)).text == ""


def test_existing_media_context_remains_available_to_decoder():
    message = payload.Message()
    message.image_message.caption = "image"
    message.image_message.context_info.stanza_id = "quoted-image"
    decoded = decode(message.SerializeToString())
    assert decoded.kind == "image_message"
    assert decoded.context.stanza_id == "quoted-image"


def test_captioned_document_keeps_timed_forwarding_context_and_outer_metadata():
    context = integer(21, 1) + integer(22, 1) + integer(25, 86400) + integer(26, 1794760000)
    document = field(7, field(8, "sample.txt") + field(17, context) + field(20, "Sample caption"))
    raw = field(53, field(1, document)) + field(35, field(3, b"sample secret"))
    decoded = decode(raw)
    assert decoded.kind == "document_message" and decoded.raw == raw
    assert decoded.context.is_forwarded and decoded.context.expiration == 86400
    assert decoded.metadata.message_secret == b"sample secret"
    normalized = payload.unwrap_captioned_document(payload.parse(raw))
    assert normalized.document_message.caption == "Sample caption"
    assert decode(field(53, field(1, field(1, "not a document")))).kind == "document_with_caption_message"


def test_known_message_context_metadata_is_not_a_second_content_body():
    message = payload.parse(encode_pin(Pin(KEY, PIN_FOR_ALL)))
    message.message_context_info.message_secret = b"secret"
    decoded = decode(message.SerializeToString())
    assert decoded.kind == "pin"
    assert decoded.known_fields == ("pin_in_chat_message",)
    assert payload.parse(decoded.raw).message_context_info.message_secret == b"secret"


def test_click_to_chat_context_and_explicit_zero_options_use_exact_fields():
    context = Context(entry_point_conversion_source="controlled-source",
                      entry_point_conversion_app="controlled-app",
                      entry_point_conversion_delay_seconds=817)
    raw_context = field(29, "controlled-source") + field(30, "controlled-app") + integer(31, 817)
    raw = field(6, field(1, "hello") + integer(10, 0) + field(17, raw_context) + integer(29, 0))
    options = TextOptions(0, 0)
    assert encode_text("hello", extended=True, context=context, text_options=options) == raw
    decoded = decode(raw)
    assert decoded.text_options == options
    assert decoded.context.entry_point_conversion_delay_seconds == 817
    assert not decoded.has_unknown_fields
    assert decode(encode_text("hello", extended=True)).text_options == TextOptions()
    with pytest.raises(ValueError):
        encode_text("hello", text_options=options)
    with pytest.raises(ValueError):
        encode_text("hello", extended=True, text_options=TextOptions(2))


def test_device_metadata_packed_uint32_and_uint64_are_not_signed_timestamps():
    device = DeviceListMetadata(b"sender", (1 << 63) + 1, (0, 128, (1 << 32) - 1),
                                0, 2, b"recipient", 0, (9,))
    metadata = MessageMetadata(device, 2, b"caller-supplied-secret", b"", 0)
    device_wire = (field(1, b"sender") + integer(2, (1 << 63) + 1)
                   + field(3, varint(0) + varint(128) + varint((1 << 32) - 1))
                   + integer(4, 0) + integer(5, 2) + field(8, b"recipient")
                   + integer(9, 0) + field(10, varint(9)))
    metadata_wire = (field(1, device_wire) + integer(2, 2)
                     + field(3, b"caller-supplied-secret") + field(4, b"") + integer(5, 0))
    raw = field(1, "text") + field(35, metadata_wire)
    assert with_metadata(encode_text("text"), metadata) == raw
    decoded = decode(raw)
    assert decoded.metadata.device_list_metadata.sender_timestamp == (1 << 63) + 1
    assert decoded.metadata.device_list_metadata.sender_key_indexes == (0, 128, (1 << 32) - 1)
    assert decoded.metadata.padding_bytes == b""
    assert not decoded.has_unknown_fields
    assert with_metadata(encode_text("text"), decoded.metadata) == raw


def test_metadata_unknowns_survive_without_becoming_a_value_producer():
    raw = field(1, "text") + field(35, field(1, field(999, b"device-future"))
                                  + field(999, b"message-future"))
    decoded = decode(raw)
    assert decoded.has_unknown_fields
    assert decoded.metadata.message_secret is None
    assert with_metadata(encode_text("text"), decoded.metadata) == raw
    with pytest.raises(TypeError):
        with_metadata(encode_text("text"), MessageMetadata(
            DeviceListMetadata(sender_key_indexes=(True,))))


def test_secret_encrypted_edit_is_kept_opaque_until_separately_authenticated():
    value = SecretEncrypted(KEY, b"ciphertext-with-tag", b"iv", 2)
    raw = field(82, field(1, KEY_WIRE) + field(2, value.enc_payload)
                + field(3, value.enc_iv) + integer(4, 2))
    assert encode_secret_encrypted(value) == raw
    decoded = decode(raw)
    assert decoded.kind == "secret_encrypted"
    assert decoded.control == value
    assert decoded.inner is None
    assert not decoded.has_unknown_fields


def test_fresh_secret_producer_has_one_32_byte_source_and_preserves_optional_state():
    calls = []

    def rng(size):
        calls.append(size)
        return bytes(range(size))

    base = MessageMetadata(device_list_metadata_version=2)
    result = fresh_message_metadata(base, random_bytes=rng)
    assert calls == [32] and result.message_secret == bytes(range(32))
    assert result.device_list_metadata_version == 2
    assert fresh_message_metadata(result, random_bytes=rng) == result
    assert calls == [32]
    with pytest.raises(ValueError):
        fresh_message_metadata(random_bytes=lambda n: bytes(31))
    with pytest.raises(ValueError):
        fresh_message_metadata(MessageMetadata(message_secret=b"short"))


def test_pin_metadata_duration_and_expiry_enum_include_explicit_zero_on_unpin():
    raw = with_metadata(encode_pin(Pin(KEY, 2, 1700000000000)), MessageMetadata(
        message_add_on_duration_in_secs=0, message_add_on_expiry_type=1))
    assert raw.startswith(field(35, integer(5, 0) + integer(9, 1)))
    assert decode(raw).metadata.message_add_on_duration_in_secs == 0
    assert decode(raw).metadata.message_add_on_expiry_type == 1
    with pytest.raises(ValueError):
        with_metadata(encode_pin(Pin()), MessageMetadata(message_add_on_expiry_type=0))
