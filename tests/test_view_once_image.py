from types import SimpleNamespace

import pytest

from whatsapp_e2ee import payload
from whatsapp_e2ee.reporting import (
    ReportingUnsupported,
    view_once_image_reporting_token_v2,
    view_once_media_reporting_token_v2,
)

_IDENTITIES = {"id": "PHOTO-1", "actor_base_jid": "1@lid", "chat_base_jid": "2@lid"}


def _photo():
    media = SimpleNamespace(
        kind="image", length=25, media_key=b"k" * 32,
        plaintext_hash=b"p" * 32, encrypted_hash=b"e" * 32,
    )
    message = payload.parse(payload.media_message(
        media, "/photo", 10_000, url="https://cdn.test.invalid/photo",
        mimetype="image/jpeg", caption="Photo", height=5, width=5,
        scans_sidecar=b"s" * 40, scan_lengths=(5, 5, 5, 10),
        mid_quality_file_sha256=b"h" * 32, view_once=True,
    ))
    ctx = message.image_message.context_info
    ctx.paired_media_type = 0
    ctx.media_domain_info.media_key_domain = 1
    ctx.media_domain_info.e2ee_media_key = media.media_key
    message.message_context_info.message_secret = b"m" * 32
    return message


def test_direct_view_once_photo_with_optional_timer_roundtrips():
    photo = _photo()
    token = view_once_image_reporting_token_v2(photo.SerializeToString(), **_IDENTITIES)
    assert payload.view_once_image(payload.parse(photo.SerializeToString()))
    ctx = photo.image_message.context_info
    ctx.expiration = 86400
    ctx.ephemeral_setting_timestamp = 1
    ctx.disappearing_mode.initiator = 0
    ctx.disappearing_mode.trigger = 1
    ctx.disappearing_mode.initiated_by_me = True
    assert payload.view_once_image(payload.parse(photo.SerializeToString()))
    assert view_once_image_reporting_token_v2(photo.SerializeToString(), **_IDENTITIES) == token
    photo.image_message.caption = "Changed"
    assert view_once_image_reporting_token_v2(photo.SerializeToString(), **_IDENTITIES) != token
    ctx.ClearField("ephemeral_setting_timestamp")
    with pytest.raises(ValueError, match="context"):
        payload.view_once_image(photo)


def test_photo_cannot_use_ordinary_preview_fields_or_mismatched_key():
    photo = _photo()
    photo.image_message.jpeg_thumbnail = b"preview"
    with pytest.raises(ValueError, match="descriptor fields"):
        payload.view_once_image(photo)
    photo.image_message.ClearField("jpeg_thumbnail")
    photo.image_message.context_info.media_domain_info.e2ee_media_key = b"x" * 32
    with pytest.raises(ValueError, match="context"):
        payload.view_once_image(photo)


def test_ordinary_and_unsupported_view_once_types_remain_distinct():
    ordinary = _photo()
    ordinary.image_message.ClearField("view_once")
    assert not payload.view_once_image(ordinary)
    with pytest.raises(ReportingUnsupported, match="view_once=true"):
        view_once_image_reporting_token_v2(ordinary.SerializeToString(), **_IDENTITIES)
    with pytest.raises(ValueError, match="wrapped view-once"):
        payload.view_once_image(payload.parse(b"\xba\x03\x00"))
    with pytest.raises(ValueError, match="view-once media"):
        payload.view_once_image(payload.parse(b"\x42\x03\xa8\x01\x01"))


def test_direct_view_once_video_requires_explicit_duration_and_omits_preview():
    media = SimpleNamespace(
        kind="video", length=25, media_key=b"k" * 32,
        plaintext_hash=b"p" * 32, encrypted_hash=b"e" * 32,
    )
    message = payload.parse(payload.media_message(
        media, "/video", 10_000, url="https://cdn.test.invalid/video",
        mimetype="video/mp4", seconds=3, height=5, width=5,
        external_share_full_video_duration_in_seconds=0, view_once=True,
    ))
    video = message.video_message
    video.context_info.paired_media_type = 0
    video.context_info.media_domain_info.media_key_domain = 1
    video.context_info.media_domain_info.e2ee_media_key = media.media_key
    message.message_context_info.message_secret = b"m" * 32
    assert payload.view_once_kind(payload.parse(message.SerializeToString())) == "video"
    with pytest.raises(ValueError, match="Unsupported view-once media"):
        payload.view_once_image(message)
    token = view_once_media_reporting_token_v2(message.SerializeToString(), **_IDENTITIES)
    video.caption = "A caption"
    assert payload.view_once_kind(message) == "video"
    assert view_once_media_reporting_token_v2(message.SerializeToString(), **_IDENTITIES) != token
    video.jpeg_thumbnail = b"preview"
    with pytest.raises(ValueError, match="descriptor fields"):
        payload.view_once_kind(message)
    video.ClearField("jpeg_thumbnail")
    video.ClearField("external_share_full_video_duration_in_seconds")
    with pytest.raises(ValueError, match="descriptor fields"):
        payload.view_once_kind(message)


def test_direct_view_once_voice_requires_waveform_but_reporting_omits_it():
    media = SimpleNamespace(
        kind="ptt", length=25, media_key=b"k" * 32,
        plaintext_hash=b"p" * 32, encrypted_hash=b"e" * 32,
    )
    message = payload.parse(payload.media_message(
        media, "/voice", 10_000, url="https://cdn.test.invalid/voice",
        mimetype="audio/ogg; codecs=opus", seconds=1, waveform=b"w" * 64, view_once=True,
    ))
    voice = message.audio_message
    voice.context_info.media_domain_info.media_key_domain = 1
    voice.context_info.media_domain_info.e2ee_media_key = media.media_key
    message.message_context_info.message_secret = b"m" * 32
    assert payload.view_once_kind(payload.parse(message.SerializeToString())) == "ptt"
    token = view_once_media_reporting_token_v2(message.SerializeToString(), **_IDENTITIES)
    voice.waveform = b"x" * 64
    assert view_once_media_reporting_token_v2(message.SerializeToString(), **_IDENTITIES) == token
    voice.waveform = b"w" * 63
    with pytest.raises(ValueError, match="voice media metadata"):
        payload.view_once_kind(message)
    voice.waveform = b"w" * 64
    voice.ptt = False
    with pytest.raises(ValueError, match="voice media metadata"):
        payload.view_once_kind(message)
