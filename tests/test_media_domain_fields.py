"""Exact optional field presence, future-field retention and native vectors."""
import json
import os
from dataclasses import replace
from pathlib import Path

import pytest

from whatsapp_e2ee import content, payload
from whatsapp_e2ee.media import Media


def test_domain_declaration_is_closed_enum_and_bytes_with_exact_numbers():
    descriptor = payload.Message.DESCRIPTOR.file.pool.FindMessageTypeByName("wa_e2ee.MediaDomainInfo")
    domain, key = descriptor.fields_by_name.values()
    assert (domain.number, domain.type, key.number, key.type) == (1, domain.TYPE_ENUM, 2, key.TYPE_BYTES)
    assert {v.number: v.name for v in domain.enum_type.values} == {
        0: "MEDIA_KEY_DOMAIN_UNKNOWN", 1: "MEDIA_KEY_DOMAIN_E2EE", 2: "MEDIA_KEY_DOMAIN_NON_E2EE"}
    context = payload.Message.DESCRIPTOR.file.pool.FindMessageTypeByName("wa_e2ee.ContextInfo")
    assert context.fields_by_name["media_domain_info"].number == 74


@pytest.mark.parametrize("domain", [None, 0, 1, 2])
def test_domain_present_empty_and_explicit_zero_are_distinct(domain):
    value = content.MediaDomainInfo(domain, b"")
    raw = content.encode_text("test", extended=True, context=content.Context(media_domain_info=value))
    decoded = content.decode(raw)
    assert decoded.context.media_domain_info.media_key_domain == domain
    assert decoded.context.media_domain_info.e2ee_media_key == b""
    assert not decoded.has_unknown_fields
    parsed = payload.parse(raw).extended_text_message.context_info.media_domain_info
    assert parsed.HasField("media_key_domain") == (domain is not None)
    assert parsed.HasField("e2ee_media_key")
    assert content.encode_text("test", extended=True, context=decoded.context) == raw


def test_absent_domain_stays_absent_and_nested_empty_stays_present():
    plain = content.decode(content.encode_text("test", extended=True, context=content.Context()))
    assert plain.context.media_domain_info is None
    empty = content.Context(media_domain_info=content.MediaDomainInfo())
    raw = content.encode_text("test", extended=True, context=empty)
    parsed = payload.parse(raw).extended_text_message.context_info
    assert parsed.HasField("media_domain_info") and not parsed.media_domain_info.ListFields()
    assert content.encode_text("test", extended=True, context=content.decode(raw).context) == raw


def test_unknown_enum_and_nested_future_field_retained_after_known_edit():
    # enum3 is outside the exact native verifier; field99 is a synthetic future leaf.
    unknown = b"\x08\x03\x98\x06\x07"
    context = content.Context(media_domain_info=content.MediaDomainInfo(raw=unknown))
    raw = content.encode_text("test", extended=True, context=context)
    parsed = content.decode(raw)
    assert parsed.has_unknown_fields and parsed.context.media_domain_info.media_key_domain is None
    assert parsed.context.media_domain_info.raw == unknown
    changed = replace(parsed.context.media_domain_info, e2ee_media_key=b"new")
    updated = content.decode(content.encode_text("test", extended=True, context=replace(parsed.context, media_domain_info=changed)))
    assert updated.has_unknown_fields
    assert updated.context.media_domain_info.media_key_domain is None
    assert updated.context.media_domain_info.e2ee_media_key == b"new"
    assert b"\x08\x03" in updated.context.media_domain_info.raw
    assert b"\x98\x06\x07" in updated.context.media_domain_info.raw


@pytest.mark.parametrize("invalid", [-1, 3, True, "1"])
def test_explicit_domain_rejects_outside_verifier_or_wrong_type(invalid):
    with pytest.raises((TypeError, ValueError)):
        content.encode_text("test", extended=True, context=content.Context(media_domain_info=content.MediaDomainInfo(invalid)))


def test_video28_uint32_presence_limits_and_shared_ptv_video_type():
    for field in ("video_message", "ptv_message"):
        message = payload.Message()
        video = getattr(message, field)
        f = video.DESCRIPTOR.fields_by_name["external_share_full_video_duration_in_seconds"]
        assert (f.number, f.type) == (28, f.TYPE_UINT32)
        assert not video.HasField(f.name)
        for value in (0, 1, 2**32 - 1):
            setattr(video, f.name, value)
            parsed = getattr(payload.parse(message.SerializeToString()), field)
            assert parsed.HasField(f.name) and getattr(parsed, f.name) == value
        for value in (-1, 2**32):
            with pytest.raises(ValueError):
                setattr(video, f.name, value)


def test_image_source_type_declares_native_enum_and_preserves_explicit_user_image():
    message = payload.Message()
    image = message.image_message
    source = image.DESCRIPTOR.fields_by_name["image_source_type"]
    assert (source.number, source.type) == (31, source.TYPE_ENUM)
    assert {v.number: v.name for v in source.enum_type.values} == {
        0: "USER_IMAGE", 1: "AI_GENERATED", 2: "AI_MODIFIED", 3: "RASTERIZED_TEXT_STATUS",
    }
    assert not image.HasField("image_source_type")
    image.image_source_type = 0
    raw = b"\x1a\x03\xf8\x01\x00"
    assert message.SerializeToString() == raw
    parsed = payload.parse(raw).image_message
    assert parsed.HasField("image_source_type") and parsed.image_source_type == 0


def test_default_media_output_unchanged_and_explicit_video_zero_only():
    for kind in ("ptv", "video", "ptt"):
        media = Media(b"k" * 32, kind, 17, b"p" * 32, b"c" * 32, b"")
        raw = payload.media_message(media, "/test", 1000)
        parsed = payload.parse(raw)
        body = getattr(parsed, "ptv_message" if kind == "ptv" else "audio_message" if kind == "ptt" else "video_message")
        assert not body.HasField("context_info")
        if kind != "ptt":
            assert not body.HasField("external_share_full_video_duration_in_seconds")
            explicit = payload.media_message(media, "/test", 1000,
                external_share_full_video_duration_in_seconds=0)
            value = getattr(payload.parse(explicit), "ptv_message" if kind == "ptv" else "video_message")
            assert value.HasField("external_share_full_video_duration_in_seconds")
            assert value.external_share_full_video_duration_in_seconds == 0


@pytest.mark.parametrize("case", ["ptt-670", "ptt-device-698", "ptv-988"])
def test_native_fresh_vectors_are_exact_and_have_no_unknown_fields(case):
    directory = os.environ.get("WA_MEDIA_DOMAIN_VIDEO28_NATIVE_FIXTURES")
    if directory is None:
        pytest.skip("private native vectors not configured")
    root = Path(directory)
    expected = (root / "expected" / (case + ".bin")).read_bytes()
    assert (root / "generated" / (case + ".bin")).read_bytes() == expected
    decoded = content.decode(expected)
    assert decoded.raw == expected and not decoded.has_unknown_fields
    if case.startswith("ptt"):
        audio = decoded.inner if decoded.inner is not None else decoded
        domain = audio.context.media_domain_info
        assert domain.media_key_domain == 1 and len(domain.e2ee_media_key) == 32
        m = payload.parse(audio.raw).audio_message
        assert domain.e2ee_media_key == m.media_key
    else:
        video = payload.parse(expected).ptv_message
        assert video.HasField("external_share_full_video_duration_in_seconds")
        assert video.external_share_full_video_duration_in_seconds == 0
    # The optional fixture contains only leaf inputs, never a raw-message template.
    fields = json.loads((root / "inputs/typed.json").read_text())["cases"][case]
    assert "raw" not in fields
