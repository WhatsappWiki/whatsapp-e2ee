"""Offline contracts from Android 2.26.43.76's card serializer and image parser."""

import pytest

from whatsapp_e2ee import payload
from whatsapp_e2ee.native_flow import url_flow_options


def image_card():
    message = payload.Message()
    card = message.interactive_message
    card.body.text = "Synthetic booking"
    card.native_flow_message.buttons.add(
        name="cta_url", button_params_json='{"display_text":"Details","url":"https://example.com/"}',
    )
    card.header.has_media_attachment = True
    image = card.header.image_message
    image.mimetype = "image/jpeg"
    image.file_length = 120
    image.direct_path = "/synthetic/image"
    image.media_key = image.file_sha256 = image.file_enc_sha256 = bytes(32)
    return message


def test_nested_image_keeps_native_card_envelope_through_own_device_wrapper():
    message = image_card()
    wrapper = payload.Message()
    wrapper.device_sent_message.message.CopyFrom(message)
    # FV3 writes header.mediaCase=4, not a top-level imageMessage. DRw.A07
    # therefore supplies no media hint to E8J.A01 / F7Q.A05 for this shape.
    for value in (message, wrapper):
        assert url_flow_options(value.SerializeToString()) == {"message_type": "text", "enc_attributes": None}


@pytest.mark.parametrize("fault", ["missing_flag", "missing_image", "bad_key", "bad_hash", "no_path", "video"])
def test_incomplete_or_unsupported_card_media_is_rejected_before_submission(fault):
    message = image_card()
    header = message.interactive_message.header
    if fault == "missing_flag":
        header.ClearField("has_media_attachment")
    elif fault == "missing_image":
        header.ClearField("image_message")
    elif fault == "bad_key":
        header.image_message.media_key = b"short"
    elif fault == "bad_hash":
        header.image_message.file_enc_sha256 = b"short"
    elif fault == "no_path":
        header.image_message.ClearField("direct_path")
    else:
        header.video_message.url = "https://example.com/synthetic"
    with pytest.raises(ValueError):
        url_flow_options(message.SerializeToString())
