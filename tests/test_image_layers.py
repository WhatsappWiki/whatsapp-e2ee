from dataclasses import replace

import pytest

from whatsapp_e2ee import content, payload
from whatsapp_e2ee.image_layers import (
    ImageLayer,
    encode_album_parent,
    encode_image_layer,
    encode_media_notify,
)

LAYER = ImageLayer("https://example.invalid/object", "/mms/image/x", b"a" * 32, b"b" * 32,
                   b"c" * 32, 10, 5, 6, 7, b"\xff\xd8\xff\xd9", b"d" * 40,
                   (1, 2, 3, 4), b"e" * 32)
MD = content.MessageMetadata(message_secret=b"s" * 32)
PARENT = content.ContentKey("15550000101@lid", True, "OWNPARENT")


def test_album_parent_and_child_have_distinct_layers_and_owned_association():
    parent = payload.parse(encode_album_parent(2, MD))
    assert parent.album_message.expected_image_count == 2
    assert parent.album_message.HasField("expected_video_count")
    assert parent.album_message.expected_video_count == 0
    child = payload.parse(encode_image_layer(LAYER, MD, variant="album_image", parent=PARENT))
    assoc = child.message_context_info.message_association
    assert assoc.association_type == 1 and not assoc.HasField("message_index")
    assert assoc.parent_message_key.id == "OWNPARENT" and assoc.parent_message_key.from_me
    assert child.image_message.context_info.paired_media_type == 0
    assert not child.image_message.context_info.HasField("status_source_type")


def test_hd_layer_uses_dedicated_wrapper_and_current_media_key():
    parent = payload.parse(encode_image_layer(LAYER, MD, variant="hd_parent"))
    assert parent.image_message.context_info.paired_media_type == 3
    assert parent.image_message.context_info.HasField("status_source_type")
    fresh = replace(LAYER, media_key=b"q" * 32, encrypted_sha256=b"w" * 32, direct_path="/mms/image/y")
    child = payload.parse(encode_image_layer(fresh, MD, variant="hd_child", parent=PARENT))
    assert not child.HasField("image_message")
    assert child.message_context_info.message_association.association_type == 10
    image = child.associated_child_message.message.image_message
    assert image.context_info.paired_media_type == 4 and image.direct_path != LAYER.direct_path
    assert image.media_key == image.context_info.media_domain_info.e2ee_media_key == fresh.media_key


def test_media_notify_uses_same_new_object_hash_length_without_secret_or_message_key():
    raw = encode_media_notify(LAYER, "https://example.invalid/express",
                              content.MessageMetadata(device_list_metadata_version=2))
    m = payload.parse(raw)
    assert m.protocol_message.type == 20 and not m.protocol_message.HasField("key")
    assert not m.message_context_info.HasField("message_secret")
    notify = m.protocol_message.media_notify_message
    assert notify.file_enc_sha256 == LAYER.encrypted_sha256 and notify.file_length == LAYER.length
    with pytest.raises(ValueError, match="does not carry"):
        encode_media_notify(LAYER, "https://example.invalid/express", MD)


def test_invalid_scan_or_wrong_owner_cannot_build_sampled_profile():
    with pytest.raises(ValueError, match="cover"):
        replace(LAYER, scan_lengths=(1, 2, 3, 5))
    with pytest.raises(ValueError, match="parent"):
        encode_image_layer(LAYER, MD, variant="hd_child", parent=replace(PARENT, from_me=False))
    with pytest.raises(ValueError, match="association"):
        encode_image_layer(LAYER, MD, parent=PARENT)
    with pytest.raises(ValueError, match="caption"):
        encode_image_layer(replace(LAYER, caption="child"), MD, variant="album_image", parent=PARENT)


@pytest.mark.parametrize("variant", ["album_image", "hd_child"])
def test_group_image_association_preserves_owned_group_parent(variant):
    parent = replace(PARENT, remote_jid="120363123456789@g.us")
    message = payload.parse(encode_image_layer(LAYER, MD, variant=variant, parent=parent))
    key = message.message_context_info.message_association.parent_message_key
    assert key.remote_jid == parent.remote_jid and key.from_me and key.id == parent.id
    assert not key.HasField("participant")
    for invalid in (replace(parent, from_me=False), replace(parent, participant="15550000101@lid"),
                    replace(parent, remote_jid="bad@g.us")):
        with pytest.raises(ValueError, match="parent"):
            encode_image_layer(LAYER, MD, variant=variant, parent=invalid)
