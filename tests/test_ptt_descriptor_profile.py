"""Explicit production field-presence profile, not a captured-PB rewrite."""

import importlib.util
import os
import sys
from pathlib import Path

import pytest

from whatsapp_e2ee import payload
from whatsapp_e2ee.media import Media


def media(kind="ptt"):
    return Media(bytes(range(32)), kind, 123, bytes([1]) * 32, bytes([2]) * 32, b"synthetic")


def test_local_default_descriptor_bytes_remain_the_same():
    implicit = payload.media_message(media(), "/mms/ptt/current", 123000,
                                     mimetype="audio/ogg; codecs=opus", seconds=2)
    explicit = payload.media_message(media(), "/mms/ptt/current", 123000,
                                     descriptor_profile="local",
                                     mimetype="audio/ogg; codecs=opus", seconds=2)
    assert implicit == explicit
    message = payload.parse(implicit)
    assert message.audio_message.HasField("direct_path")
    assert not message.HasField("message_context_info")


@pytest.mark.parametrize("kind", ["image", "video", "audio", "ptt", "document", "sticker", "gif", "ptv"])
def test_default_profile_bytes_equal_sealed_parent_builder(kind):
    configured = os.environ.get("WA_MEDIA_PARENT_SOURCE")
    if not configured:
        pytest.skip("WA_MEDIA_PARENT_SOURCE is not configured")
    path = Path(configured).resolve() / "whatsapp_e2ee/payload.py"
    spec = importlib.util.spec_from_file_location("whatsapp_e2ee._parent_payload_for_test", path)
    parent = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = parent
    spec.loader.exec_module(parent)
    arguments = (media(kind), "/mms/current-source", 123000)
    metadata = {"mimetype": "application/x-synthetic"}
    assert payload.media_message(*arguments, **metadata) == parent.media_message(*arguments, **metadata)


def test_observed_ptt_profile_builds_exact_selected_field_presence_without_direct_path():
    raw = payload.media_message(media(), "/not-written", 123000,
                                descriptor_profile="observed-ptt-url-v1",
                                url="https://local.invalid/current-upload", seconds=2,
                                mimetype="audio/ogg; codecs=opus")
    value = payload.parse(raw).audio_message
    assert [field.number for field, _ in value.ListFields()] == [1, 2, 3, 4, 5, 6, 7, 8, 10]
    assert value.url == "https://local.invalid/current-upload"
    assert value.seconds == 2 and value.ptt is True
    assert not value.HasField("direct_path")
    assert not value.HasField("waveform") and not value.HasField("streaming_sidecar")


@pytest.mark.parametrize("url", [None, "", "http://local.invalid/x", "https://local.invalid",
                                 "https://u:p@local.invalid/x", "https://local.invalid/x#f"])
def test_observed_profile_requires_a_logical_https_url(url):
    with pytest.raises(ValueError):
        payload.media_message(media(), "/unused", 0, descriptor_profile="observed-ptt-url-v1",
                              url=url, seconds=2, mimetype="audio/ogg; codecs=opus")


@pytest.mark.parametrize("kind", ["audio", "image", "video", "document"])
def test_opt_in_profile_does_not_silently_change_other_media(kind):
    with pytest.raises(ValueError):
        payload.media_message(media(kind), "/unused", 0, descriptor_profile="observed-ptt-url-v1",
                              url="https://local.invalid/x", seconds=2,
                              mimetype="audio/ogg; codecs=opus")


@pytest.mark.parametrize("changes", [{"seconds": True}, {"seconds": -1}, {"seconds": 1 << 32},
                                     {"mimetype": "audio/ogg"}, {"waveform": b"x"},
                                     {"streaming_sidecar": b"x"}, {"ptt": False}])
def test_explicit_profile_rejects_unobserved_fields_and_invalid_values(changes):
    values = {"url": "https://local.invalid/x", "seconds": 2,
              "mimetype": "audio/ogg; codecs=opus", **changes}
    with pytest.raises(ValueError):
        payload.media_message(media(), "/unused", 0,
                              descriptor_profile="observed-ptt-url-v1", **values)
