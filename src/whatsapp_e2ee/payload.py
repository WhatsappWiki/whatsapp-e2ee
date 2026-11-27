"""Generated proto2 chat codecs and transport-independent payload helpers.

Field definitions live in schema/message.proto. Unknown fields survive parsing
and serialization; policy and supported-message projections remain separate.
"""

from google.protobuf.unknown_fields import UnknownFieldSet

from .schema.message_pb2 import DESCRIPTOR as _DESCRIPTOR
from .schema.message_pb2 import ContextInfo, Message

# Kept for descriptor-introspection callers; no runtime schema construction.
pool = _DESCRIPTOR.pool
_COMMON_MEDIA_FIELDS = (
    "media_key", "file_sha256", "file_enc_sha256", "direct_path", "file_length",
    "media_key_timestamp", "context_info",
)
MEDIA = {
    kind: (Message.DESCRIPTOR.fields_by_name[kind + "_message"].number,
           *(Message.DESCRIPTOR.fields_by_name[kind + "_message"].message_type.fields_by_name[name].number
             for name in _COMMON_MEDIA_FIELDS[:-1]))
    for kind in ("image", "video", "audio", "document", "sticker")
}
EXTRA = {
    kind: [
        (field.number, field.name, field.type,
         field.message_type.name if field.message_type else field.enum_type.name if field.enum_type else None,
         field.is_repeated)
        for field in Message.DESCRIPTOR.fields_by_name[kind + "_message"].message_type.fields
        if field.name not in _COMMON_MEDIA_FIELDS
    ]
    for kind in MEDIA
}


def text(value):
    return Message(conversation=value).SerializeToString()


def parse(raw):
    m = Message()
    m.ParseFromString(raw)
    return m


def unwrap_captioned_document(message):
    """Return the ordinary document inside the observed caption wrapper."""
    if (not message.HasField("document_with_caption_message") or any(
            field.name not in ("document_with_caption_message", "message_context_info")
            for field, _ in message.ListFields())):
        return message
    inner = message.document_with_caption_message.message
    if not inner.HasField("document_message") or any(
        field.name not in ("document_message", "message_context_info") for field, _ in inner.ListFields()
    ):
        return message
    if message.HasField("message_context_info") and not inner.HasField("message_context_info"):
        document = Message()
        document.CopyFrom(inner)
        document.message_context_info.CopyFrom(message.message_context_info)
        return document
    return inner


_VIEW_ONCE_WRAPPERS = (37, 55, 59)
_VIEW_ONCE_MEDIA_FIELDS = {
    "url", "mimetype", "file_sha256", "file_length", "media_key", "file_enc_sha256",
    "direct_path", "media_key_timestamp", "context_info", "view_once",
}
_VIEW_ONCE_IMAGE_FIELDS = _VIEW_ONCE_MEDIA_FIELDS | {
    "height", "width", "scans_sidecar", "scan_lengths", "mid_quality_file_sha256",
}
_VIEW_ONCE_VIDEO_FIELDS = _VIEW_ONCE_MEDIA_FIELDS | {
    "height", "width", "seconds", "external_share_full_video_duration_in_seconds",
}
_VIEW_ONCE_VOICE_FIELDS = _VIEW_ONCE_MEDIA_FIELDS | {"seconds", "ptt", "waveform"}
_VIEW_ONCE_TIMER_FIELDS = {"expiration", "ephemeral_setting_timestamp", "disappearing_mode"}


def _view_once_descriptor(message, root, required_fields, mimetype, *, optional_fields=()):
    roots = {field.name for field, _ in message.ListFields()}
    if message.ByteSize() > 1 << 20 or roots - {root, "message_context_info"}:
        raise ValueError("Invalid direct view-once media")
    canonical = Message()
    canonical.CopyFrom(message)
    canonical.DiscardUnknownFields()
    if canonical != message:
        raise ValueError("Unknown fields in direct view-once media")
    media = getattr(message, root)
    fields = {field.name for field, _ in media.ListFields()}
    if fields.difference(optional_fields) != required_fields:
        raise ValueError("Invalid view-once media descriptor fields")
    if (media.mimetype != mimetype or not media.url or not media.direct_path.startswith("/")
            or not all(len(digest) == 32 for digest in (
                media.media_key, media.file_sha256, media.file_enc_sha256,
            ))
            or not media.file_length or media.media_key_timestamp < 0):
        raise ValueError("Invalid view-once media metadata")
    return media


def _view_once_context(media, base):
    context = media.context_info
    fields = {field.name for field, _ in context.ListFields()}
    if (fields not in (base, base | _VIEW_ONCE_TIMER_FIELDS) or context.paired_media_type != 0
            or context.media_domain_info.media_key_domain != 1
            or context.media_domain_info.e2ee_media_key != media.media_key):
        raise ValueError("Invalid view-once media context")
    if context.HasField("expiration"):
        mode = context.disappearing_mode
        if (context.expiration not in (86400, 604800, 7776000) or context.ephemeral_setting_timestamp <= 0
                or {field.name for field, _ in mode.ListFields()} != {"initiator", "trigger", "initiated_by_me"}
                or mode.initiator != 0 or mode.trigger != 1):
            raise ValueError("Invalid view-once media timer")


def _view_once_kind(message, *, image_only):
    if not isinstance(message, Message):
        raise TypeError("Expected a parsed Message")
    if (any(message.HasField(name) for name in (
            "view_once_message", "view_once_message_v2", "view_once_message_v2_extension"))
            or any(field.field_number in _VIEW_ONCE_WRAPPERS for field in UnknownFieldSet(message))):
        raise ValueError("Unsupported wrapped view-once message")
    if message.ptv_message.view_once or (
        image_only and (message.video_message.view_once or message.audio_message.view_once)
    ):
        raise ValueError("Unsupported view-once media")
    base = {"paired_media_type", "media_domain_info"}
    if message.image_message.view_once:
        image = _view_once_descriptor(message, "image_message", _VIEW_ONCE_IMAGE_FIELDS, "image/jpeg",
                                      optional_fields=("caption",))
        if (not image.width or not image.height or len(image.scan_lengths) != 4 or not all(image.scan_lengths)
                or sum(image.scan_lengths) != image.file_length or len(image.scans_sidecar) != 40
                or len(image.mid_quality_file_sha256) != 32):
            raise ValueError("Invalid view-once photo media metadata")
        _view_once_context(image, base)
        return "image"
    if message.video_message.view_once:
        video = _view_once_descriptor(message, "video_message", _VIEW_ONCE_VIDEO_FIELDS, "video/mp4",
                                      optional_fields=("caption",))
        if (not video.width or not video.height or not video.seconds
                or video.external_share_full_video_duration_in_seconds != 0):
            raise ValueError("Invalid view-once video media metadata")
        _view_once_context(video, base)
        return "video"
    if message.audio_message.view_once:
        voice = _view_once_descriptor(message, "audio_message", _VIEW_ONCE_VOICE_FIELDS,
                                      "audio/ogg; codecs=opus")
        if not voice.ptt or not voice.seconds or len(voice.waveform) != 64:
            raise ValueError("Invalid view-once voice media metadata")
        _view_once_context(voice, {"media_domain_info"})
        return "ptt"
    return None


def view_once_kind(message):
    """Return the supported direct view-once media kind, or None for ordinary messages."""
    return _view_once_kind(message, image_only=False)


def view_once_image(message):
    """Recognize the observed direct photo and reject other view-once media."""
    return _view_once_kind(message, image_only=True) == "image"


def distribution(group, raw):
    m = Message()
    m.sender_key_distribution_message.group_id = group
    m.sender_key_distribution_message.distribution = raw
    return m.SerializeToString()


def device_sent(destination, raw, phash=None):
    m = Message()
    m.device_sent_message.destination_jid = destination
    inner = parse(raw)
    if inner.HasField("message_context_info"):
        m.message_context_info.CopyFrom(inner.message_context_info)
        inner.ClearField("message_context_info")
    m.device_sent_message.message.CopyFrom(inner)
    if phash is not None:
        m.device_sent_message.phash = phash
    return m.SerializeToString()


def media_message(media, direct_path, timestamp_ms, *, descriptor_profile="local", **metadata):
    if descriptor_profile not in ("local", "observed-ptt-url-v1"):
        raise ValueError("Unsupported media descriptor profile")
    url_only = descriptor_profile == "observed-ptt-url-v1"
    if url_only:
        from urllib.parse import urlsplit

        if media.kind != "ptt" or set(metadata) != {"url", "mimetype", "seconds"}:
            raise ValueError("Observed URL-only PTT requires exactly URL, mimetype and seconds")
        url = urlsplit(metadata["url"]) if isinstance(metadata["url"], str) else None
        if (url is None or url.scheme != "https" or not url.hostname or not url.path
                or url.username or url.password or url.fragment):
            raise ValueError("Observed URL-only PTT requires a logical HTTPS URL")
        if (metadata["mimetype"] != "audio/ogg; codecs=opus"
                or type(metadata["seconds"]) is not int
                or not 0 <= metadata["seconds"] < 1 << 32):
            raise ValueError("Unsupported observed PTT mimetype or duration")
    kind = {"gif": "video", "ptv": "video", "ptt": "audio"}.get(media.kind, media.kind)
    if kind not in MEDIA:
        raise ValueError("Unsupported media descriptor")
    if (not url_only and not direct_path) or timestamp_ms < 0:
        raise ValueError("Invalid media metadata")
    m = Message()
    d = getattr(m, "ptv_message" if media.kind == "ptv" else kind + "_message")
    d.media_key = media.media_key
    d.file_sha256 = media.plaintext_hash
    d.file_enc_sha256 = media.encrypted_hash
    if not url_only:
        d.direct_path = direct_path
    d.file_length = media.length
    d.media_key_timestamp = timestamp_ms // 1000
    allowed = {field[1] for field in EXTRA[kind]}
    for field, value in metadata.items():
        if field not in allowed:
            raise ValueError("Unsupported media metadata: " + field)
        if d.DESCRIPTOR.fields_by_name[field].is_repeated:
            getattr(d, field).extend(value)
        else:
            setattr(d, field, value)
    if media.kind == "ptt":
        d.ptt = True
    if media.kind == "gif":
        d.gif_playback = True
    return m.SerializeToString()


def classify(raw):
    """Keep unsupported legal messages intact; this is not an authenticity test."""
    m = parse(raw)
    if m.HasField("device_sent_message"):
        m = m.device_sent_message.message
    names = [f.name for f, _ in m.ListFields() if f.name != "message_context_info"]
    return tuple(names) if names else ("unsupported",)


def extended_text(value, *, context=None, **metadata):
    m = Message()
    d = m.extended_text_message
    d.text = value
    for field, val in metadata.items():
        if field not in d.DESCRIPTOR.fields_by_name or field in ("text", "context_info"):
            raise ValueError("Unsupported extended text metadata: " + field)
        setattr(d, field, val)
    if context is not None:
        if isinstance(context, bytes):
            d.context_info.ParseFromString(context)
        else:
            d.context_info.CopyFrom(context)
    return m.SerializeToString()


def context_info(
    *,
    stanza_id=None,
    participant=None,
    quoted=None,
    remote_jid=None,
    mentioned=(),
    forwarding_score=None,
    is_forwarded=None,
):
    context = ContextInfo()
    for field, value in (
        ("stanza_id", stanza_id),
        ("participant", participant),
        ("remote_jid", remote_jid),
        ("forwarding_score", forwarding_score),
        ("is_forwarded", is_forwarded),
    ):
        if value is not None:
            setattr(context, field, value)
    if quoted is not None:
        context.quoted_message.CopyFrom(parse(quoted))
    context.mentioned_jid.extend(mentioned)
    return context


__all__ = [
    "MEDIA",
    "EXTRA",
    "text",
    "parse",
    "unwrap_captioned_document",
    "view_once_image",
    "view_once_kind",
    "distribution",
    "device_sent",
    "media_message",
    "classify",
    "extended_text",
    "context_info",
    "Message",
]
