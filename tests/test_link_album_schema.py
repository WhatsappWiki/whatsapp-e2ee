"""Payload declarations establish schema, not media/UI producer behavior."""

import base64
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from whatsapp_e2ee import content, payload


def nested(name):
    from google.protobuf import message_factory

    return message_factory.GetMessageClass(payload.pool.FindMessageTypeByName("wa_e2ee." + name))()


@pytest.mark.parametrize(
    "name,field",
    [
        ("FaviconMMSMetadata", "media_key_timestamp"),
        ("FaviconMMSMetadata", "thumbnail_height"),
        ("FaviconMMSMetadata", "thumbnail_width"),
        ("MediaNotify", "file_length"),
        ("Album", "expected_image_count"),
        ("Album", "expected_video_count"),
        ("MessageAssociation", "association_type"),
        ("MessageAssociation", "message_index"),
        ("ContextInfo", "paired_media_type"),
        ("ContextInfo", "status_source_type"),
    ],
)
def test_missing_and_explicit_zero_remain_distinct(name, field):
    m = nested(name)
    assert not m.HasField(field)
    setattr(m, field, 0)
    assert m.HasField(field) and m.SerializeToString()
    copy = type(m)()
    copy.ParseFromString(m.SerializeToString())
    assert copy.HasField(field) and getattr(copy, field) == 0
    copy.ClearField(field)
    assert not copy.HasField(field) and not copy.SerializeToString()


@pytest.mark.parametrize(
    "root,child",
    [
        ("extended_text_message", "favicon_mms_metadata"),
        ("protocol_message", "media_notify_message"),
        ("message_context_info", "message_association"),
        ("associated_child_message", "message"),
        ("album_message", "context_info"),
    ],
)
def test_explicit_empty_nested_message_preserved(root, child):
    m = payload.Message()
    p = getattr(m, root)
    getattr(p, child).SetInParent()
    parsed = payload.parse(m.SerializeToString())
    assert parsed.HasField(root) and getattr(parsed, root).HasField(child)
    assert not getattr(getattr(parsed, root), child).ListFields()


@pytest.mark.parametrize(
    "enum,expected",
    [
        ("AssociationType", set(range(23)) - {4, 14}),
        ("PairedMediaType", set(range(13))),
        ("StatusSourceType", set(range(6))),
    ],
)
def test_closed_enum_numbers_match_full_apk_for_number(enum, expected):
    descriptor = payload.pool.FindEnumTypeByName("wa_e2ee." + enum)
    assert set(descriptor.values_by_number) == expected


@pytest.mark.parametrize(
    "name,field,unknown",
    [
        ("MessageAssociation", "association_type", 4),
        ("MessageAssociation", "association_type", 14),
        ("ContextInfo", "paired_media_type", 13),
        ("ContextInfo", "status_source_type", 6),
    ],
)
def test_unknown_enum_is_preserved_as_unknown_not_coerced_to_default(name, field, unknown):
    m = nested(name)
    f = m.DESCRIPTOR.fields_by_name[field]
    with pytest.raises(ValueError):
        setattr(m, field, unknown)

    def vi(value):
        b = []
        while value > 127:
            b.append((value & 127) | 128)
            value >>= 7
        return bytes(b + [value])

    raw = vi(f.number << 3) + vi(unknown)
    m.ParseFromString(raw)
    assert not m.HasField(field) and m.SerializeToString() == raw
    m.DiscardUnknownFields()
    assert not m.SerializeToString()


@pytest.mark.parametrize("value", [-(1 << 31), -1, 0, (1 << 31) - 1])
def test_association_index_is_signed_int32(value):
    m = nested("MessageAssociation")
    m.message_index = value
    p = type(m)()
    p.ParseFromString(m.SerializeToString())
    assert p.HasField("message_index") and p.message_index == value


@pytest.mark.parametrize("value", [-(1 << 31) - 1, 1 << 31])
def test_association_index_overflow_rejected(value):
    with pytest.raises(ValueError):
        nested("MessageAssociation").message_index = value


def test_bytes_fields_do_not_invent_sample_length_constraints():
    m = nested("FaviconMMSMetadata")
    m.media_key = b""
    m.thumbnail_sha256 = b"x"
    m.thumbnail_enc_sha256 = b"z" * 65
    p = type(m)()
    p.ParseFromString(m.SerializeToString())
    assert p.HasField("media_key") and p.media_key == b""
    assert p.thumbnail_sha256 == b"x" and len(p.thumbnail_enc_sha256) == 65


@pytest.mark.parametrize(
    "root,kind",
    [("album_message", "album_message"), ("associated_child_message", "associated_child_message")],
)
def test_recognition_is_not_an_image_dto_or_business_authorization(root, kind):
    m = payload.Message()
    getattr(m, root).SetInParent()
    m.message_context_info.message_secret = b"s" * 32
    raw = m.SerializeToString()
    v = content.decode(raw)
    assert v.raw == raw and v.kind == kind and v.known_fields == (root,)
    assert not v.has_unknown_fields and v.text is None and v.inner is None
    assert v.control is None and v.context is None and v.metadata.message_secret == b"s" * 32


def test_future_unknown_field_retains_exact_decoded_raw():
    m = payload.Message()
    m.album_message.expected_image_count = 2
    raw = m.SerializeToString() + b"\xd8\x07\x01"
    v = content.decode(raw)
    assert v.raw == raw and v.has_unknown_fields and payload.parse(raw).SerializeToString() == raw


def test_all_eight_default_media_builders_still_equal_baseline():
    # Frozen synthetic baseline489 outputs; no private parent source needed in CI.
    expected = {
        "image": "802ecf341fb8cc5cb06ae54fda97c5abd2376c2fb8f24aec225d9d220db0b9ec",
        "video": "5532816c10746ecb082abbb8daeda75e5b370464d02d03aba6a95438c021010b",
        "audio": "5f2d279643103e917fb3693de0c89957dfe747165fcc42980d034c582d921897",
        "document": "4c6dc38813ac9d1a570fb2f8ab9a16b01c0ab1d3bfec84f3392512ca5acbb596",
        "sticker": "6e5875489de034a62c8dcee2781bbe0ac9d1f773e104ba6e76c1f0a3497525b6",
        "gif": "4f32e328f5215aea35a8669d9e56e32b2c4369780edcae8253009788312bcfc4",
        "ptt": "53c640dcf6be46c6e2c915041f254d99dc57ca18a3ebdd08300c28cbd09bf07a",
        "ptv": "9fcd207615c3b82cc4042307ed6ffcc331908894d1aa8c3df8195efe805e78fa",
    }
    for kind, digest in expected.items():
        descriptor = SimpleNamespace(
            kind=kind,
            media_key=b"k" * 32,
            plaintext_hash=b"p" * 32,
            encrypted_hash=b"e" * 32,
            length=17,
        )
        actual = payload.media_message(descriptor, "/local-test/synthetic", 1700000000123)
        assert hashlib.sha256(actual).hexdigest() == digest
    assert payload.text("baseline") == b"\x0a\x08baseline"
    assert payload.extended_text("baseline") == b"\x32\x0a\x0a\x08baseline"


LABELS = ["m14-direct", "m14-own"] + ["m20-call-" + str(i) for i in range(9, 26)]


@pytest.mark.parametrize("label", LABELS)
def test_actual_official_samples_rebuilt_from_named_typed_leaf_inputs(label):
    value = os.environ.get("WA_LINK_ALBUM_NATIVE_FIXTURES")
    if not value:
        pytest.skip("Private official vectors not supplied")
    root = Path(value)
    inputs = json.loads((root / "inputs/typed.private.json").read_text())
    (item,) = [m for m in inputs["messages"] if m["label"] == label]

    def assign(message, values):
        for name, value in values.items():
            field = message.DESCRIPTOR.fields_by_name[name]
            if field.type == field.TYPE_MESSAGE:
                getattr(message, name).SetInParent()
                assign(getattr(message, name), value)
            elif field.is_repeated:
                getattr(message, name).extend(value)
            else:
                setattr(
                    message,
                    name,
                    base64.b64decode(value["b64"], validate=True)
                    if field.type == field.TYPE_BYTES
                    else value,
                )

    fresh = payload.Message()
    assign(fresh, item["fields"])
    assert fresh.SerializeToString() == (root / "expected" / f"{label}.bin").read_bytes()
