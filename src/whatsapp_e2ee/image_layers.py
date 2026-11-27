"""Fresh plaintext for the sampled JPEG, album, HD pair and MediaNotify shapes.

This only assembles caller-supplied current resource descriptions and metadata.
The caller owns compression, upload, scan sidecar, identities and send order.
"""

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from whatsapp_e2ee import content, payload

_LID = re.compile(r"[1-9][0-9]{4,19}@lid")
_GROUP = re.compile(r"[1-9][0-9]{4,25}@g\.us")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_PAIRING = {"standard": 0, "hd_parent": 3, "hd_child": 4, "album_image": 0}


def _number(value, upper, label, *, minimum=0):
    if type(value) is not int or not minimum <= value < upper:
        raise ValueError(f"Invalid {label}")
    return value


def _bytes(value, size, label):
    if type(value) is not bytes or len(value) != size:
        raise ValueError(f"Expected {size}-byte {label}")
    return value


def _https(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 4096:
        raise ValueError("Expected a current HTTPS object URL")
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or not parsed.path
            or parsed.username or parsed.password or parsed.fragment):
        raise ValueError("Expected a current HTTPS object URL")
    return value


def _text(value, limit, label):
    if not isinstance(value, str) or len(value.encode("utf-8")) > limit:
        raise ValueError(f"Invalid {label}")
    return value


@dataclass(frozen=True)
class ImageLayer:
    url: str = field(repr=False)
    direct_path: str = field(repr=False)
    plaintext_sha256: bytes = field(repr=False)
    encrypted_sha256: bytes = field(repr=False)
    media_key: bytes = field(repr=False)
    length: int
    width: int
    height: int
    media_key_seconds: int
    jpeg_thumbnail: bytes = field(repr=False)
    scans_sidecar: bytes = field(repr=False)
    scan_lengths: tuple[int, ...]
    mid_quality_sha256: bytes | None = field(repr=False)
    caption: str | None = None

    def __post_init__(self):
        _https(self.url)
        if (not isinstance(self.direct_path, str) or not self.direct_path.startswith("/")
                or self.direct_path.startswith("//") or len(self.direct_path) > 4096):
            raise ValueError("Expected a relative direct path for this image object")
        for value in (self.plaintext_sha256, self.encrypted_sha256, self.media_key):
            _bytes(value, 32, "current image hash or key")
        _number(self.length, 2**64, "image length", minimum=1)
        _number(self.width, 2**32, "width", minimum=1)
        _number(self.height, 2**32, "height", minimum=1)
        _number(self.media_key_seconds, 2**63, "media-key time")
        thumb = self.jpeg_thumbnail
        if (type(thumb) is not bytes or not 4 <= len(thumb) <= 65536
                or not thumb.startswith(b"\xff\xd8") or not thumb.endswith(b"\xff\xd9")):
            raise ValueError("Expected a bounded JPEG thumbnail")
        web = self.mid_quality_sha256 is None
        if type(self.scan_lengths) is not tuple or not (
            2 <= len(self.scan_lengths) <= 32 if web else len(self.scan_lengths) == 4
        ):
            raise ValueError("Unexpected progressive scan count")
        for part in self.scan_lengths:
            _number(part, 2**32, "scan length", minimum=1)
        if sum(self.scan_lengths) != self.length - (2 if web else 0):
            raise ValueError("Scan lengths do not cover the declared image")
        _bytes(self.scans_sidecar, 10 * len(self.scan_lengths), "progressive scan sidecar")
        if not web:
            _bytes(self.mid_quality_sha256, 32, "mid-quality image hash")
        if self.caption is not None:
            _text(self.caption, 8192, "caption")


def _metadata(message, metadata, *, secret):
    if (not isinstance(metadata, content.MessageMetadata) or metadata.raw
            or (metadata.device_list_metadata is not None and metadata.device_list_metadata.raw)
            or metadata.padding_bytes is not None or metadata.message_add_on_duration_in_secs is not None
            or metadata.message_add_on_expiry_type is not None):
        raise ValueError("Expected explicit current image metadata")
    if secret:
        _bytes(metadata.message_secret, 32, "message secret")
    elif metadata.message_secret is not None:
        raise ValueError("MediaNotify does not carry a message secret")
    return payload.parse(content.with_metadata(message.SerializeToString(), metadata))


def _parent_key(parent, association):
    if (not isinstance(parent, content.ContentKey) or parent.from_me is not True
            or not isinstance(parent.remote_jid, str)
            or not (_LID.fullmatch(parent.remote_jid) or _GROUP.fullmatch(parent.remote_jid))
            or not isinstance(parent.id, str) or not _ID.fullmatch(parent.id)
            or parent.participant is not None):
        raise ValueError("Expected an owned LID or group parent key")
    association.parent_message_key.remote_jid = parent.remote_jid
    association.parent_message_key.from_me = True
    association.parent_message_key.id = parent.id


def encode_image_layer(layer, metadata, *, variant="standard", parent=None):
    if type(layer) is not ImageLayer or variant not in _PAIRING:
        raise ValueError("Unsupported image layer")
    if (parent is not None) != (variant in ("hd_child", "album_image")):
        raise ValueError("Image association and variant differ")
    if variant == "album_image" and layer.caption is not None:
        raise ValueError("Image child caption is outside the sampled album profile")
    message = payload.Message()
    image = (message.associated_child_message.message.image_message
             if variant == "hd_child" else message.image_message)
    image.url = layer.url
    image.direct_path = layer.direct_path
    image.mimetype = "image/jpeg"
    image.media_key = layer.media_key
    image.file_sha256 = layer.plaintext_sha256
    image.file_enc_sha256 = layer.encrypted_sha256
    image.file_length = layer.length
    image.width, image.height = layer.width, layer.height
    image.media_key_timestamp = layer.media_key_seconds
    image.jpeg_thumbnail = layer.jpeg_thumbnail
    image.scans_sidecar = layer.scans_sidecar
    image.scan_lengths.extend(layer.scan_lengths)
    web = layer.mid_quality_sha256 is None
    if not web:
        image.mid_quality_file_sha256 = layer.mid_quality_sha256
    if layer.caption is not None:
        image.caption = layer.caption
    if not web or variant in ("hd_parent", "hd_child"):
        image.context_info.paired_media_type = _PAIRING[variant]
    if not web:
        ctx = image.context_info
        if variant in ("standard", "hd_parent"):
            ctx.status_source_type = 0
        ctx.media_domain_info.media_key_domain = 1
        ctx.media_domain_info.e2ee_media_key = layer.media_key
    message = _metadata(message, metadata, secret=True)
    if parent is not None:
        association = message.message_context_info.message_association
        association.association_type = 10 if variant == "hd_child" else 1
        _parent_key(parent, association)
    return message.SerializeToString()


def encode_album_parent(image_count, metadata, *, caption=None):
    message = payload.Message()
    album = message.album_message
    album.expected_image_count = _number(image_count, 2**32, "image count", minimum=2)
    album.expected_video_count = 0
    if caption is not None:
        album.caption = _text(caption, 8192, "caption")
    return _metadata(message, metadata, secret=True).SerializeToString()


def encode_media_notify(layer, express_path_url, metadata):
    if type(layer) is not ImageLayer:
        raise ValueError("MediaNotify needs a current image object")
    message = payload.Message()
    message.protocol_message.type = 20
    notify = message.protocol_message.media_notify_message
    notify.express_path_url = _https(express_path_url)
    notify.file_enc_sha256 = layer.encrypted_sha256
    notify.file_length = layer.length
    return _metadata(message, metadata, secret=False).SerializeToString()


__all__ = ["ImageLayer", "encode_album_parent", "encode_image_layer", "encode_media_notify"]
