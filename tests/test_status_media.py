import hmac
from base64 import b64encode

import pytest

from whatsapp_e2ee import media, payload
from whatsapp_e2ee.reporting import ReportingUnsupported, group_media_reporting_token_v2
from whatsapp_e2ee.status_media import (
    decode_status_media,
    encode_status_media,
    status_media_reporting_token_v2,
)


def _binary(tag, body):
    assert len(body) < 128
    return bytes([tag, len(body)]) + body


def _descriptor(kind, mimetype, caption, path):
    encrypted = media.encrypt(b"synthetic content", kind, media_key=bytes(range(32)))
    thumb = b"\xff\xd8preview\xff\xd9"
    if kind == "image":
        metadata = dict(scan_lengths=[4, 4, 4, 5], scans_sidecar=b"s" * 40,
                        mid_quality_file_sha256=b"m" * 32)
    else:
        remote = media.encrypt(thumb, "video-thumbnail", media_key=encrypted.media_key)
        metadata = dict(seconds=1, streaming_sidecar=b"s" * 10, thumbnail_direct_path="/thumbnail",
                        thumbnail_sha256=remote.plaintext_hash, thumbnail_enc_sha256=remote.encrypted_hash)
    return encrypted, payload.media_message(
        encrypted, path, 1000, mimetype=mimetype, caption=caption, url="https://test.invalid/enc",
        width=80, height=64, jpeg_thumbnail=thumb, **metadata,
    )


@pytest.mark.parametrize(
    ("kind", "mimetype", "root", "key_tag", "caption_tag", "path_tag"),
    [
        ("image", "image/jpeg", 0x1a, 0x42, 0x1a, 0x5a),
        ("video", "video/mp4", 0x4a, 0x32, 0x3a, 0x6a),
    ],
)
def test_status_media_reporting_v2_uses_native_selected_fields(kind, mimetype, root, key_tag, caption_tag, path_tag):
    caption, path = "Status", "/encrypted"
    encrypted, descriptor = _descriptor(kind, mimetype, caption, path)
    poster_id = b64encode(b"p" * 32).decode("ascii")
    secret = b"s" * 32
    serialized = encode_status_media(descriptor, poster_status_id=poster_id, message_secret=secret)
    decoded = decode_status_media(serialized)
    assert (decoded.kind, decoded.caption, decoded.poster_status_id, decoded.message_secret) == (
        kind, caption, poster_id, secret,
    )
    message = payload.parse(decoded.descriptor)
    attachment = getattr(message, kind + "_message")
    assert attachment.direct_path == path and attachment.jpeg_thumbnail == b"\xff\xd8preview\xff\xd9"
    assert attachment.media_key == encrypted.media_key
    context = attachment.context_info
    assert context.HasField("forwarding_score") and context.forwarding_score == 0
    assert context.HasField("paired_media_type") and context.paired_media_type == 0
    assert context.HasField("status_source_type") and context.status_source_type == (kind == "video")
    if kind == "video":
        assert attachment.HasField("external_share_full_video_duration_in_seconds")
        assert attachment.external_share_full_video_duration_in_seconds == 0
    fields = {
        0x12: mimetype.encode(), key_tag: encrypted.media_key,
        caption_tag: caption.encode(), path_tag: path.encode(),
    }
    selected = b"".join(_binary(tag, value) for tag, value in sorted(fields.items()))
    selected += b"\x8a\x01\x03\xa8\x01\x00"
    extract = hmac.digest(b"", secret, "sha256")
    key = hmac.digest(extract, b"LOCAL-ID123456@lidstatus@broadcastReport Token\x01", "sha256")
    expected = hmac.digest(key, _binary(root, selected), "sha256")[:16]
    assert status_media_reporting_token_v2(serialized, id="LOCAL-ID", actor_base_jid="123456@lid") == expected


def test_synced_native_status_photo_accepts_baseline_jpeg_without_relaxing_received_status():
    _, descriptor = _descriptor("image", "image/jpeg", "Status", "/enc")
    poster_id = b64encode(bytes(32)).decode("ascii")
    body = payload.parse(encode_status_media(descriptor, poster_status_id=poster_id, message_secret=b"s" * 32))
    for field in ("scan_lengths", "scans_sidecar", "mid_quality_file_sha256"):
        body.image_message.ClearField(field)
    body.image_message.context_info.ClearField("forwarding_score")
    raw = body.SerializeToString()
    with pytest.raises(ValueError, match="progressive Status image descriptor"):
        decode_status_media(raw)
    assert decode_status_media(raw, allow_native_sync=True).caption == "Status"
    body.image_message.ClearField("media_key")
    with pytest.raises(ValueError, match="Invalid ordinary Status media descriptor"):
        decode_status_media(body.SerializeToString(), allow_native_sync=True)


def test_status_media_rejects_extra_business_content_and_view_once():
    _, descriptor = _descriptor("image", "image/jpeg", "Status", "/enc")
    poster_id = b64encode(bytes(32)).decode("ascii")
    serialized = encode_status_media(descriptor, poster_status_id=poster_id, message_secret=b"s" * 32)
    with pytest.raises(ValueError):
        decode_status_media(serialized + b"\x0a\x01x")
    message = payload.parse(serialized)
    # ImageMessage.viewOnce is outside the ordinary Status profile.
    media_body = message.image_message.SerializeToString()
    message.image_message.ParseFromString(media_body + b"\xc8\x01\x01")
    with pytest.raises(ValueError, match="canonical image or video"):
        decode_status_media(message.SerializeToString())


@pytest.mark.parametrize(("kind", "mime", "root", "key_tag", "caption_tag", "path_tag"), [
    ("image", "image/jpeg", 0x1A, 0x42, 0x1A, 0x5A),
    ("video", "video/mp4", 0x4A, 0x32, 0x3A, 0x6A),
])
def test_group_media_reporting_uses_forwarding_fields_and_destination(kind, mime, root, key_tag, caption_tag, path_tag):
    caption, path = "Group fixture", "/encrypted"
    encrypted = media.encrypt(b"synthetic content", kind, media_key=bytes(range(32)))
    raw = payload.media_message(encrypted, path, 1000, mimetype=mime, caption=caption, width=80, height=64,
                                jpeg_thumbnail=b"\xff\xd8preview\xff\xd9")
    message = payload.parse(raw)
    attachment = getattr(message, kind + "_message")
    context = attachment.context_info
    context.forwarding_score = 2
    context.is_forwarded = True
    context.expiration = 86400
    context.disappearing_mode.initiator = 0
    context.disappearing_mode.trigger = 1
    message.message_context_info.message_secret = secret = b"s" * 32
    selected = b"".join(_binary(tag, value) for tag, value in sorted({
        0x12: mime.encode(), key_tag: encrypted.media_key, caption_tag: caption.encode(), path_tag: path.encode(),
    }.items())) + b"\x8a\x01\x06\xa8\x01\x02\xb0\x01\x01"
    identity = {"id": "LOCAL-ID", "actor_base_jid": "123456@lid", "group_jid": "120363000000001234@g.us"}
    extract = hmac.digest(b"", secret, "sha256")
    key = hmac.digest(extract, b"LOCAL-ID123456@lid120363000000001234@g.usReport Token\x01", "sha256")
    expected = hmac.digest(key, _binary(root, selected), "sha256")[:16]
    assert group_media_reporting_token_v2(message.SerializeToString(), **identity) == expected
    attachment.ClearField("caption")
    assert group_media_reporting_token_v2(message.SerializeToString(), **identity) != expected
    attachment.view_once = True
    with pytest.raises(ReportingUnsupported, match="ordinary group media"):
        group_media_reporting_token_v2(message.SerializeToString(), **identity)


def test_status_media_requires_native_context_field_presence():
    _, descriptor = _descriptor("image", "image/jpeg", "Status", "/enc")
    poster_id = b64encode(bytes(32)).decode("ascii")
    serialized = encode_status_media(descriptor, poster_status_id=poster_id, message_secret=b"s" * 32)
    message = payload.parse(serialized)
    message.image_message.context_info.ClearField("status_source_type")
    with pytest.raises(ValueError, match="Status media context"):
        decode_status_media(message.SerializeToString())
