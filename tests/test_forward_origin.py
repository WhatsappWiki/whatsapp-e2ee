"""ContextInfo field67 schema behavior; business forwarding policy is separate."""

import base64
import json
import os
from pathlib import Path

import pytest

from whatsapp_e2ee import payload
from whatsapp_e2ee.content import (
    Context,
    MessageMetadata,
    TextOptions,
    decode,
    encode_text,
    with_metadata,
)


def _field(number, data):
    tag = number * 8 + 2
    prefix = bytearray()
    while tag > 127:
        prefix.append((tag & 127) | 128)
        tag >>= 7
    prefix.append(tag)
    assert len(data) < 128
    return bytes(prefix) + bytes([len(data)]) + data


@pytest.mark.parametrize("origin", [None, 0, 1, 2, 3, 4, 5])
def test_forward_origin_optional_enum_presence(origin):
    raw = encode_text("text", extended=True, context=Context(forward_origin=origin))
    message = payload.parse(raw)
    context = message.extended_text_message.context_info
    assert context.HasField("forward_origin") is (origin is not None)
    assert context.SerializeToString() == (b"" if origin is None else b"\x98\x04" + bytes([origin]))
    decoded = decode(raw)
    assert decoded.context.forward_origin == origin
    assert not decoded.has_unknown_fields
    assert encode_text(decoded.text, extended=True, context=decoded.context) == raw


@pytest.mark.parametrize("origin", [False, True, 0.0, "0", b"0"])
def test_forward_origin_rejects_non_integer_types(origin):
    with pytest.raises(TypeError, match="forward_origin must be int or None"):
        encode_text("text", extended=True, context=Context(forward_origin=origin))


@pytest.mark.parametrize("origin", [-1, 6, 0xFFFFFFFF])
def test_forward_origin_rejects_unknown_enum_on_write(origin):
    with pytest.raises(ValueError):
        encode_text("text", extended=True, context=Context(forward_origin=origin))


def test_unknown_forward_origin_is_retained_without_becoming_explicit_zero():
    context = b"\x98\x04\x06"
    raw = _field(6, _field(1, b"text") + _field(17, context))
    message = payload.parse(raw)
    assert not message.extended_text_message.context_info.HasField("forward_origin")
    decoded = decode(raw)
    assert decoded.context.forward_origin is None
    assert decoded.has_unknown_fields
    assert decoded.context.raw == context
    assert encode_text(decoded.text, extended=True, context=decoded.context) == raw


def test_explicit_origin_and_unrelated_unknown_context_field_survive_roundtrip():
    context = b"\x98\x04\x00" + _field(123, b"q")
    raw = _field(6, _field(1, b"text") + _field(17, context))
    decoded = decode(raw)
    assert decoded.context.forward_origin == 0
    assert decoded.has_unknown_fields
    assert encode_text(decoded.text, extended=True, context=decoded.context) == raw


def test_native_first_forward_from_independent_typed_inputs():
    directory = os.environ.get("WA_FORWARD_ORIGIN67_NATIVE_FIXTURES")
    if not directory:
        pytest.skip("Set WA_FORWARD_ORIGIN67_NATIVE_FIXTURES for the private Native PB fixture")
    root = Path(directory)
    # Generate from explicit typed inputs before reading the independent expectation.
    # This fixture supplies captured metadata; it does not reproduce its RNG source.
    fields = json.loads((root / "inputs/fields.json").read_text())
    context = fields["context"]
    assert context == {"forwarding_score": 1, "is_forwarded": True, "forward_origin": 0}
    body = encode_text(fields["text"], extended=True, context=Context(**context),
                       text_options=TextOptions(**fields["text_options"]))
    secret = base64.b64decode(fields["message_secret_b64"], validate=True)
    assert len(secret) == 32
    fresh = with_metadata(body, MessageMetadata(message_secret=secret))
    expected = (root / "expected/native.protobuf.bin").read_bytes()
    assert len(fresh) == len(expected) == 99
    assert fresh == expected
    value = decode(fresh)
    assert value.known_fields == ("extended_text_message",)
    assert value.metadata.message_secret == secret
    assert value.context.forward_origin == 0
    assert not value.has_unknown_fields
