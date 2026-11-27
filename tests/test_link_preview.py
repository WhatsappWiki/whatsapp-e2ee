from dataclasses import replace
from itertools import product

import pytest

from whatsapp_e2ee import content, media, payload
from whatsapp_e2ee.link_preview import (
    InlineJPEG,
    LinkThumbnail,
    OrdinaryLinkPreview,
    encode_link_preview,
)

URL = "Https://current.example/page"
PREVIEW = OrdinaryLinkPreview(text="look at " + URL, matched_text=URL)
INLINE = InlineJPEG(data=b"\xff\xd8\xffinline fixture\xff\xd9")


def thumbnail(role, key, path):
    return LinkThumbnail(role=role, direct_path=path, plaintext_sha256=b"p" * 32,
                         encrypted_sha256=b"e" * 32, media_key=key, key_timestamp_s=42,
                         height=49 if role == "favicon" else 630,
                         width=49 if role == "favicon" else 630)


MAIN = thumbnail("main", b"a" * 32, "/media/main-owned")
FAVICON = thumbnail("favicon", b"b" * 32, "/media/favicon-owned")


def test_optional_resources_are_independent_and_never_supply_message_metadata():
    for inline, main, favicon in product((None, INLINE), (None, MAIN), (None, FAVICON)):
        body = encode_link_preview(replace(PREVIEW, inline_jpeg=inline, main_thumbnail=main, favicon=favicon))
        message = payload.parse(body)
        value = message.extended_text_message
        assert value.HasField("jpeg_thumbnail") == (inline is not None)
        assert value.HasField("thumbnail_direct_path") == (main is not None)
        assert value.HasField("favicon_mms_metadata") == (favicon is not None)
        if inline:
            assert value.jpeg_thumbnail == inline.data
        if main:
            assert (value.thumbnail_height, value.thumbnail_width) == (630, 630)
            assert value.media_key == main.media_key
        if favicon:
            small = value.favicon_mms_metadata
            assert (small.thumbnail_height, small.thumbnail_width) == (49, 49)
            assert small.media_key == favicon.media_key
        assert not message.HasField("message_context_info")
        assert not content.decode(body).has_unknown_fields


def test_observed_zero_presence_and_text_fields_are_preserved():
    default = payload.parse(encode_link_preview(PREVIEW)).extended_text_message
    explicit = payload.parse(encode_link_preview(replace(
        PREVIEW, preview_type=0, invite_link_group_type_v2=0, title="", description="different",
    ))).extended_text_message
    assert explicit.text == PREVIEW.text and explicit.matched_text == URL
    for name in ("preview_type", "invite_link_group_type_v2"):
        assert not default.HasField(name) and explicit.HasField(name) and getattr(explicit, name) == 0
    assert not default.HasField("title") and explicit.HasField("title") and explicit.title == ""
    assert explicit.description == "different"


def test_new_preview_cannot_automatically_reuse_old_url_path_or_key():
    first = replace(PREVIEW, inline_jpeg=INLINE, main_thumbnail=MAIN, favicon=FAVICON)
    old_body = encode_link_preview(first)
    next_url = "https://next.example/"
    with pytest.raises(ValueError, match="current text"):
        replace(first, text=next_url)
    replacement = OrdinaryLinkPreview(text=next_url, matched_text=next_url)
    new_body = encode_link_preview(replacement)
    assert new_body != old_body and URL.encode() not in new_body
    for resource in (MAIN, FAVICON):
        assert resource.direct_path.encode() not in new_body and resource.media_key not in new_body
    new_main = thumbnail("main", b"c" * 32, "/media/replacement")
    fresh = encode_link_preview(replace(replacement, main_thumbnail=new_main))
    decoded = payload.parse(fresh).extended_text_message
    assert decoded.media_key == new_main.media_key and decoded.thumbnail_direct_path == new_main.direct_path
    assert not decoded.HasField("favicon_mms_metadata") and not decoded.HasField("jpeg_thumbnail")
    assert encode_link_preview(first) == old_body


def test_separate_link_thumbnail_encryptions_use_the_same_domain_with_different_keys():
    domain = "link-thumbnail"
    assert media.INFO[domain] == "WhatsApp Link Thumbnail Keys"
    left = media.encrypt(b"test main plaintext", domain, media_key=b"c" * 32)
    right = media.encrypt(b"test favicon plaintext", domain, media_key=b"d" * 32)
    main = replace(MAIN, media_key=left.media_key, plaintext_sha256=left.plaintext_hash,
                   encrypted_sha256=left.encrypted_hash)
    favicon = replace(FAVICON, media_key=right.media_key, plaintext_sha256=right.plaintext_hash,
                      encrypted_sha256=right.encrypted_hash)
    value = payload.parse(encode_link_preview(replace(
        PREVIEW, main_thumbnail=main, favicon=favicon,
    ))).extended_text_message
    for stored, encrypted, plaintext in ((value, left, b"test main plaintext"),
                                         (value.favicon_mms_metadata, right, b"test favicon plaintext")):
        assert media.decrypt(encrypted.blob, stored.media_key, domain,
                             plaintext_hash=stored.thumbnail_sha256,
                             encrypted_hash=stored.thumbnail_enc_sha256) == plaintext
    with pytest.raises(media.IntegrityError):
        media.decrypt(left.blob, value.favicon_mms_metadata.media_key, domain,
                      plaintext_hash=value.thumbnail_sha256, encrypted_hash=value.thumbnail_enc_sha256)


def test_malformed_or_cross_bound_preview_parts_are_rejected():
    for changes in ({"preview_type": True}, {"invite_link_group_type_v2": 1},
                    {"main_thumbnail": FAVICON}, {"favicon": MAIN},
                    {"main_thumbnail": MAIN, "favicon": replace(FAVICON, media_key=MAIN.media_key)},
                    {"main_thumbnail": MAIN, "favicon": replace(FAVICON, direct_path=MAIN.direct_path)}):
        with pytest.raises(ValueError):
            replace(PREVIEW, **changes)
    for changes in ({"media_key": b"x"}, {"height": 0}, {"width": True},
                    {"key_timestamp_s": -1}, {"direct_path": "https://foreign.example/object"},
                    {"direct_path": "//foreign.example/object"}):
        with pytest.raises(ValueError):
            replace(MAIN, **changes)
    with pytest.raises(ValueError):
        InlineJPEG(data=b"broken")
