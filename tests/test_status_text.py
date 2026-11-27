import hmac
import struct
from base64 import b64encode

import pytest

from whatsapp_e2ee.payload import parse
from whatsapp_e2ee.reporting import (
    ReportingUnsupported, native_status_text_reporting_token_v2, status_text_reporting_token_v2,
)
from whatsapp_e2ee.status_text import (
    StatusFeatureEligibilities,
    StatusText,
    decode_status_delete,
    decode_status_text,
    derive_poster_status_id,
    encode_status_delete,
    encode_status_text,
)


def _binary(tag: bytes, body: bytes) -> bytes:
    assert len(body) < 128
    return tag + bytes([len(body)]) + body


def _post(**changes):
    return encode_status_text(**{
        "text": "动态",
        "text_argb": 0xF1234567,
        "background_argb": 0xFF234567,
        "font": 0,
        "feature_eligibilities": StatusFeatureEligibilities(False, False, True),
        "poster_status_id": b64encode(bytes(reversed(range(32)))).decode("ascii"),
        "message_secret": bytes(range(32)),
        **changes,
    })


def test_status_text_exact_protobuf_profile():
    text = "动态".encode()
    poster_id = b64encode(bytes(reversed(range(32))))
    context = (
        b"\xa8\x01\x00\x8a\x03\x06\x10\x00\x20\x00\x28\x01\x80\x04\x04"
        + _binary(b"\xfa\x04", poster_id)
    )
    extended = (
        _binary(b"\x0a", text) + b"\x3d" + struct.pack("<I", 0xF1234567)
        + b"\x45" + struct.pack("<I", 0xFF234567) + b"\x48\x00\x50\x00"
        + _binary(b"\x8a\x01", context) + b"\xe8\x01\x00"
    )
    expected = _binary(b"\x32", extended) + _binary(b"\x9a\x02", b"\x1a\x20" + bytes(range(32)))
    assert _post() == expected
    assert decode_status_text(expected) == StatusText(
        "动态", 0xF1234567, 0xFF234567, 0, StatusFeatureEligibilities(False, False, True),
        poster_id.decode("ascii"), bytes(range(32)),
    )


def test_status_rejects_other_wire_profiles_and_missing_explicit_zeros():
    message = parse(_post())
    message.extended_text_message.context_info.feature_eligibilities.ClearField("cannot_be_ranked")
    with pytest.raises(ValueError, match="Unsupported Status text protobuf profile"):
        decode_status_text(message.SerializeToString())
    with pytest.raises(ValueError, match="Unsupported Status text protobuf profile"):
        decode_status_text(_post() + b"\x0a\x01x")


def test_native_compact_status_preserves_text_and_authenticates_reporting():
    compact = parse(_post(text="Compact Status"))
    extended = compact.extended_text_message
    extended.ClearField("text_argb")
    extended.ClearField("preview_type")
    extended.ClearField("invite_link_group_type_v2")
    extended.context_info.ClearField("forwarding_score")
    feature = extended.context_info.feature_eligibilities
    feature.ClearField("cannot_be_ranked")
    feature.cannot_be_reacted_to = False
    raw = compact.SerializeToString()
    status = decode_status_text(raw)
    assert (status.text, status.text_argb, status.background_argb, status.font) == (
        "Compact Status", 0xFFFFFFFF, 0xFF234567, 0,
    )
    assert status.reporting_uses_phone
    secret = bytes(range(32))
    normalized = _binary(b"\x32", _binary(b"\x0a", b"Compact Status"))
    extract = hmac.digest(b"", secret, "sha256")
    key = hmac.digest(extract, b"LOCAL-ID15550100100@s.whatsapp.netstatus@broadcastReport Token\x01", "sha256")
    assert native_status_text_reporting_token_v2(raw, id="LOCAL-ID", actor_base_jid="15550100100@s.whatsapp.net") == (
        hmac.digest(key, normalized, "sha256")[:16]
    )
    with pytest.raises(ReportingUnsupported, match="publisher phone JID"):
        native_status_text_reporting_token_v2(raw, id="LOCAL-ID", actor_base_jid="123456@lid")
    with pytest.raises(ValueError, match="Unsupported Status text protobuf profile"):
        decode_status_text(raw + b"\x0a\x01x")


def test_web_status_without_android_poster_context():
    message = parse(_post())
    extended = message.extended_text_message
    extended.ClearField("context_info")
    extended.ClearField("text_argb")
    extended.ClearField("preview_type")
    raw = message.SerializeToString()
    status = decode_status_text(raw, allow_web=True)
    assert (status.text, status.text_argb, status.poster_status_id) == ("动态", 0xFFFFFFFF, "")
    with pytest.raises(ValueError):
        decode_status_text(raw)
    with pytest.raises(ValueError, match="Web Status"):
        decode_status_text(raw + b"\x0a\x01x", allow_web=True)


def test_status_delete_keeps_original_id_type_zero_and_empty_metadata():
    key = _binary(b"\x0a", b"status@broadcast") + b"\x10\x01" + _binary(b"\x1a", b"POST")
    expected = _binary(b"\x62", _binary(b"\x0a", key) + b"\x10\x00") + b"\x9a\x02\x00"
    assert encode_status_delete(id="POST") == expected
    assert decode_status_delete(expected) == "POST"
    with pytest.raises(ValueError, match="Unsupported Status delete protobuf profile"):
        decode_status_delete(expected[:-3])


def test_poster_id_uses_persistent_account_secret_and_current_stanza_id():
    secret = bytes(range(32))
    key = b"status@broadcast_LOCAL-ID_1_status_me"
    expected = b64encode(hmac.digest(secret, key, "sha256")).decode()
    assert derive_poster_status_id(id="LOCAL-ID", thread_user_secret=secret) == expected
    assert derive_poster_status_id(id="NEXT-ID", thread_user_secret=secret) != expected
    assert derive_poster_status_id(id="LOCAL-ID", thread_user_secret=bytes(32)) != expected


def test_status_reporting_token_matches_independent_hkdf_and_content_filter():
    secret = bytes(range(32))
    id, actor = "LOCAL-ID", "123456@lid"
    content = _binary(b"\x32", _binary(b"\x0a", "动态".encode()) + b"\x8a\x01\x03\xa8\x01\x00")
    extract = hmac.digest(b"", secret, "sha256")
    key = hmac.digest(extract, b"LOCAL-ID123456@lidstatus@broadcastReport Token\x01", "sha256")
    expected = hmac.digest(key, content, "sha256")[:16]
    assert status_text_reporting_token_v2(_post(), id=id, actor_base_jid=actor) == expected
    assert status_text_reporting_token_v2(_post(font=3), id=id, actor_base_jid=actor) == expected
    assert status_text_reporting_token_v2(_post(text="其他"), id=id, actor_base_jid=actor) != expected
    assert status_text_reporting_token_v2(_post(), id="NEXT-ID", actor_base_jid=actor) != expected
    with pytest.raises(ReportingUnsupported, match="primary Status publisher LID"):
        status_text_reporting_token_v2(_post(), id=id, actor_base_jid="123456@s.whatsapp.net")
