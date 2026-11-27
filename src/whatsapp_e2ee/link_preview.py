"""Typed protobuf writer for the observed ordinary-link preview profile.

The inline JPEG and the two uploaded MMS objects are separate inputs.
This module does not retrieve, encrypt, upload, or cache them.
"""

from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlsplit

from whatsapp_e2ee import payload

_INLINE_LIMIT = 65535
_PATH_LIMIT = 4096


@dataclass(frozen=True, kw_only=True)
class InlineJPEG:
    data: bytes = field(repr=False)

    def __post_init__(self):
        if (not isinstance(self.data, bytes) or not 4 < len(self.data) <= _INLINE_LIMIT
                or not self.data.startswith(b"\xff\xd8\xff") or not self.data.endswith(b"\xff\xd9")):
            raise ValueError("Expected a bounded inline JPEG")


@dataclass(frozen=True, kw_only=True)
class LinkThumbnail:
    """One complete MMS descriptor from a separately prepared link-thumbnail object."""

    role: Literal["main", "favicon"]
    direct_path: str = field(repr=False)
    plaintext_sha256: bytes
    encrypted_sha256: bytes
    media_key: bytes = field(repr=False)
    key_timestamp_s: int
    height: int
    width: int

    def __post_init__(self):
        if self.role not in ("main", "favicon"):
            raise ValueError("Unknown link thumbnail role")
        path = self.direct_path
        if (not isinstance(path, str) or not 1 < len(path) <= _PATH_LIMIT
                or not path.startswith("/") or path.startswith("//")
                or any(not 33 <= ord(c) < 127 or c in "\\#" for c in path)):
            raise ValueError("Expected a relative MMS direct path")
        if any(not isinstance(v, bytes) or len(v) != 32
               for v in (self.plaintext_sha256, self.encrypted_sha256, self.media_key)):
            raise ValueError("Link thumbnail hashes and media key must be 32 bytes")
        if type(self.key_timestamp_s) is not int or not 0 <= self.key_timestamp_s < 2**63:
            raise ValueError("Expected a nonnegative int64 timestamp in seconds")
        if any(type(v) is not int or not 0 < v < 2**32 for v in (self.height, self.width)):
            raise ValueError("Expected positive uint32 link thumbnail dimensions")


@dataclass(frozen=True, kw_only=True)
class OrdinaryLinkPreview:
    text: str
    matched_text: str
    description: str | None = None
    title: str | None = None
    preview_type: int | None = None
    invite_link_group_type_v2: int | None = None
    inline_jpeg: InlineJPEG | None = None
    main_thumbnail: LinkThumbnail | None = None
    favicon: LinkThumbnail | None = None

    def __post_init__(self):
        url = self.matched_text
        if (not isinstance(self.text, str) or not isinstance(url, str)
                or not url.lower().startswith(("http://", "https://")) or url not in self.text
                or any(c.isspace() or ord(c) < 32 or ord(c) == 127 or c == "\\" for c in url)):
            raise ValueError("Expected an explicit HTTP(S) link in the current text")
        parsed = urlsplit(url)
        if not parsed.hostname or parsed.username is not None or parsed.password is not None:
            raise ValueError("Expected an HTTP(S) link with a host")
        if any(v is not None and not isinstance(v, str) for v in (self.description, self.title)):
            raise TypeError("Link preview title and description must be strings or None")
        if any(v is not None and (type(v) is not int or v != 0)
               for v in (self.preview_type, self.invite_link_group_type_v2)):
            raise ValueError("Only absent or explicit zero ordinary-link flags are supported")
        if self.inline_jpeg is not None and not isinstance(self.inline_jpeg, InlineJPEG):
            raise TypeError("Expected an InlineJPEG")
        for value, role in ((self.main_thumbnail, "main"), (self.favicon, "favicon")):
            if value is not None and (not isinstance(value, LinkThumbnail) or value.role != role):
                raise ValueError("Link thumbnail is in the wrong preview slot")
        if self.main_thumbnail is not None and self.favicon is not None:
            if (self.main_thumbnail.media_key == self.favicon.media_key
                    or self.main_thumbnail.direct_path == self.favicon.direct_path):
                raise ValueError("Link thumbnail and favicon require independent media keys and paths")


def _write_thumbnail(target, descriptor, *, dimensions=True):
    target.thumbnail_direct_path = descriptor.direct_path
    target.thumbnail_sha256 = descriptor.plaintext_sha256
    target.thumbnail_enc_sha256 = descriptor.encrypted_sha256
    target.media_key = descriptor.media_key
    target.media_key_timestamp = descriptor.key_timestamp_s
    if dimensions:
        target.thumbnail_height = descriptor.height
        target.thumbnail_width = descriptor.width


def encode_link_preview(preview, *, web=False):
    """Build one ExtendedText body from current explicit ordinary-preview inputs."""
    if not isinstance(preview, OrdinaryLinkPreview):
        raise TypeError("Expected an OrdinaryLinkPreview")
    message = payload.Message()
    value = message.extended_text_message
    value.text = preview.text
    value.matched_text = preview.matched_text
    for name in ("description", "title", "preview_type", "invite_link_group_type_v2"):
        field_value = getattr(preview, name)
        if field_value is not None:
            setattr(value, name, field_value)
    if preview.inline_jpeg is not None:
        value.jpeg_thumbnail = preview.inline_jpeg.data
    if preview.main_thumbnail is not None:
        _write_thumbnail(value, preview.main_thumbnail)
    if preview.favicon is not None:
        _write_thumbnail(value.favicon_mms_metadata, preview.favicon, dimensions=not web)
    return message.SerializeToString()


__all__ = ["InlineJPEG", "LinkThumbnail", "OrdinaryLinkPreview", "encode_link_preview"]
