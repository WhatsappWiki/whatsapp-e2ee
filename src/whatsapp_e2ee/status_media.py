"""Image and video Status protobufs carried by the ordinary SenderKey route."""

from dataclasses import dataclass

from whatsapp_e2ee.reporting import status_media_reporting_token_v2
from whatsapp_e2ee.status_text import (
    StatusFeatureEligibilities,
    _parse_status_payload,
    _validate_poster_id,
)

_ROOTS = {"image_message": "image", "video_message": "video"}
_MIME = {"image": "image/jpeg", "video": "video/mp4"}
_SOURCE = {"image": 0, "video": 1}
_FEATURE_FIELDS = ("cannot_be_ranked", "can_be_reshared", "can_receive_multi_react")
_STATUS_CONTEXT_FIELDS = {
    "feature_eligibilities", "forwarding_score", "status_source_type", "poster_status_id",
    "paired_media_type",
}


@dataclass(frozen=True)
class StatusMedia:
    kind: str
    caption: str | None
    descriptor: bytes
    poster_status_id: str
    message_secret: bytes


def _media_message(raw, *, contains_metadata, require_progressive_image=True):
    message = _parse_status_payload(raw)
    message.DiscardUnknownFields()
    fields = {field.name for field, _ in message.ListFields()}
    roots = fields & _ROOTS.keys()
    if len(roots) != 1 or message.SerializeToString() != raw:
        raise ValueError("Expected a canonical image or video Status protobuf")
    root, = roots
    if fields != ({root, "message_context_info"} if contains_metadata else {root}):
        raise ValueError("Expected one image or video Status descriptor")
    media = getattr(message, root)
    kind = _ROOTS[root]
    if media.HasField("view_once"):
        raise ValueError("Expected a canonical image or video Status protobuf")
    if (media.mimetype != _MIME[kind] or not media.direct_path.startswith("/") or not media.url
            or len(media.media_key) != 32 or len(media.file_sha256) != 32
            or len(media.file_enc_sha256) != 32 or not media.file_length
            or not media.width or not media.height or not media.jpeg_thumbnail.startswith(b"\xff\xd8")
            or not media.jpeg_thumbnail.endswith(b"\xff\xd9")
            or not media.HasField("media_key_timestamp") or media.media_key_timestamp < 0
            or (kind == "video" and media.gif_playback)):
        raise ValueError("Invalid ordinary Status media descriptor")
    if kind == "image" and require_progressive_image and (len(media.scan_lengths) != 4 or not all(media.scan_lengths)
            or sum(media.scan_lengths) != media.file_length or len(media.scans_sidecar) != 40
            or len(media.mid_quality_file_sha256) != 32):
        raise ValueError("Invalid progressive Status image descriptor")
    if kind == "video" and (not media.seconds or not media.streaming_sidecar
            or len(media.streaming_sidecar) % 10 or not media.thumbnail_direct_path.startswith("/")
            or len(media.thumbnail_sha256) != 32 or len(media.thumbnail_enc_sha256) != 32):
        raise ValueError("Invalid Status video descriptor")
    if not contains_metadata and media.HasField("context_info"):
        raise ValueError("Expected a Status media descriptor without message context")
    return message, media, kind


def encode_status_media(
    descriptor: bytes,
    *,
    poster_status_id: str | None,
    message_secret: bytes,
    feature_eligibilities: StatusFeatureEligibilities = StatusFeatureEligibilities(False, False, True),
) -> bytes:
    """Build an image/video Status from a prepared encrypted media descriptor."""
    message, media, kind = _media_message(descriptor, contains_metadata=False)
    if poster_status_id is None:
        if not isinstance(message_secret, bytes) or len(message_secret) != 32:
            raise ValueError("The Status message secret must contain 32 bytes")
        message.message_context_info.message_secret = message_secret
        return message.SerializeToString()
    _validate_poster_id(poster_status_id)
    if not isinstance(message_secret, bytes) or len(message_secret) != 32:
        raise ValueError("The Status message secret must contain 32 bytes")
    if not isinstance(feature_eligibilities, StatusFeatureEligibilities):
        raise ValueError("Expected Status feature eligibilities")
    context = media.context_info
    for name in _FEATURE_FIELDS:
        value = getattr(feature_eligibilities, name)
        if type(value) is not bool:
            raise ValueError("Status feature eligibilities must be boolean")
        setattr(context.feature_eligibilities, name, value)
    context.forwarding_score = 0
    context.paired_media_type = 0
    context.status_source_type = _SOURCE[kind]
    context.poster_status_id = poster_status_id
    if kind == "video":
        media.external_share_full_video_duration_in_seconds = 0
    message.message_context_info.message_secret = message_secret
    return message.SerializeToString()


def decode_status_media(raw: bytes, *, allow_web=False, allow_native_sync=False) -> StatusMedia:
    """Validate the current ordinary Status and return its media descriptor."""
    message, media, kind = _media_message(raw, contains_metadata=True,
                                         require_progressive_image=not allow_native_sync)
    context = media.context_info
    if allow_native_sync:
        if context.HasField("poster_status_id"):
            _validate_poster_id(context.poster_status_id)
    elif not (allow_web and not media.HasField("context_info")):
        _validate_poster_id(context.poster_status_id)
        if ({field.name for field, _ in context.ListFields()} != _STATUS_CONTEXT_FIELDS
                or tuple(field.name for field, _ in context.feature_eligibilities.ListFields()) != _FEATURE_FIELDS
                or context.forwarding_score or context.paired_media_type or context.status_source_type != _SOURCE[kind]):
            raise ValueError("Invalid ordinary Status media context")
        if kind == "video" and (not media.HasField("external_share_full_video_duration_in_seconds")
                or media.external_share_full_video_duration_in_seconds):
            raise ValueError("Invalid ordinary Status video duration metadata")
    metadata = message.message_context_info
    if ([field.name for field, _ in metadata.ListFields()] != ["message_secret"]
            or len(metadata.message_secret) != 32):
        raise ValueError("Invalid Status media message secret")
    secret = metadata.message_secret
    message.ClearField("message_context_info")
    return StatusMedia(
        kind, media.caption if media.HasField("caption") else None, message.SerializeToString(),
        context.poster_status_id, secret,
    )


__all__ = [
    "StatusMedia", "decode_status_media", "encode_status_media", "status_media_reporting_token_v2",
]
