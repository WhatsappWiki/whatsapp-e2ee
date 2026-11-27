"""Progressive integrity fields for an already encoded, bound image object."""

from dataclasses import dataclass
from enum import Enum
from hmac import compare_digest

from whatsapp_e2ee import media
from whatsapp_e2ee.media_layout import scan_chunk_sizes

_MAX_OBJECT_BYTES = 2 * 1024 * 1024
_SOI = b"\xff\xd8"
_FF = b"\xff"
_SOF2, _SOS, _EOI = 0xC2, 0xDA, 0xD9
_SEGMENTS = frozenset((_SOF2, _SOS, 0xC4, 0xDB, 0xDD, 0xFE, *range(0xE0, 0xF0)))


class ScanProfile(Enum):
    REENCODED = "reencoded"
    REENCODED_HIGH_QUALITY = "reencoded-high-quality"
    PASSTHROUGH = "passthrough"
    WEB = "web"


@dataclass(frozen=True)
class ProgressiveImageIntegrity:
    scan_lengths: tuple[int, ...]
    encrypted_chunk_sizes: tuple[int, ...]
    scans_sidecar: bytes
    mid_quality_file_sha256: bytes | None


def _bounded_bytes(data: bytes, label: str) -> None:
    if type(data) is not bytes or not 0 < len(data) <= _MAX_OBJECT_BYTES:
        raise ValueError(f"{label} must be nonempty bytes within 2 MiB")


def _marker(data: bytes, start: int, *, entropy: bool) -> tuple[int, int, int]:
    while start < len(data):
        offset = data.find(_FF, start) if entropy else start
        if offset < 0 or data[offset] != 0xFF:
            break
        cursor = offset + 1
        while cursor < len(data) and data[cursor] == 0xFF:
            cursor += 1
        if cursor == len(data):
            break
        code = data[cursor]
        if entropy and (code == 0 or 0xD0 <= code <= 0xD7):
            start = cursor + 1
            continue
        # A fill run ends in the FF which prefixes the actual marker.
        return cursor - 1, code, cursor + 1
    raise ValueError("Missing or truncated JPEG marker")


def _frame_info(data: bytes) -> tuple[tuple[int, int], frozenset[int]]:
    if len(data) < 6 or data[0] != 8:
        raise ValueError("Expected a nonempty 8-bit progressive frame")
    height = int.from_bytes(data[1:3], "big")
    width = int.from_bytes(data[3:5], "big")
    if not width or not height:
        raise ValueError("Expected a nonempty 8-bit progressive frame")
    count = data[5]
    components = frozenset(data[6::3])
    if not 1 <= count <= 4 or len(data) != 6 + 3 * count or len(components) != count:
        raise ValueError("Invalid progressive JPEG components")
    return (width, height), components


def _check_scan(data: bytes, components: frozenset[int]) -> None:
    if not data or not 1 <= data[0] <= len(components) or len(data) != 4 + 2 * data[0]:
        raise ValueError("Invalid JPEG scan header")
    selectors = frozenset(data[1:-3:2])
    if len(selectors) != data[0] or not selectors <= components:
        raise ValueError("JPEG scan refers to invalid frame components")


def _jpeg_info(jpeg: bytes, *, web=False) -> tuple[tuple[int, int], tuple[int, ...]]:
    if not jpeg.startswith(_SOI):
        raise ValueError("Expected JPEG SOI")
    cursor = len(_SOI)
    entropy = False
    components = frozenset()
    dimensions = None
    starts = []
    ends = []
    while True:
        offset, code, payload = _marker(jpeg, cursor, entropy=entropy)
        if entropy and offset <= cursor:
            raise ValueError("Empty JPEG entropy scan")
        if entropy and web:
            ends.append(offset)
        if code == _EOI:
            if dimensions is None or not starts or payload != len(jpeg):
                raise ValueError("Expected one complete JPEG without trailing data")
            return dimensions, tuple(ends) if web else (*starts[1:], offset)
        if code not in _SEGMENTS or payload + 2 > len(jpeg):
            raise ValueError("Unsupported or truncated progressive JPEG segment")
        size = int.from_bytes(jpeg[payload:payload + 2], "big")
        end = payload + size
        if size < 2 or end > len(jpeg):
            raise ValueError("Invalid JPEG segment size")
        entropy = code == _SOS
        if code == _SOF2:
            if components:
                raise ValueError("Only one progressive JPEG frame is supported")
            dimensions, components = _frame_info(jpeg[payload + 2:end])
        elif entropy:
            _check_scan(jpeg[payload + 2:end], components)
            starts.append(offset)
            if len(starts) > (32 if web else 9):
                raise ValueError("Unsupported progressive JPEG scan count")
        cursor = end


def jpeg_dimensions(jpeg: bytes) -> tuple[int, int]:
    """Return the SOF2 dimensions of a supported progressive JPEG."""
    _bounded_bytes(jpeg, "JPEG")
    dimensions, _ = _jpeg_info(jpeg, web=True)
    return dimensions


def jpeg_scan_lengths(jpeg: bytes, *, profile: ScanProfile) -> tuple[int, ...]:
    """Group an already encoded progressive JPEG using an explicit native profile."""
    _bounded_bytes(jpeg, "JPEG")
    if not isinstance(profile, ScanProfile):
        raise ValueError("Select a progressive JPEG scan profile")
    _, offsets = _jpeg_info(jpeg, web=profile is ScanProfile.WEB)
    count = len(offsets)
    if profile is ScanProfile.WEB:
        # Web ends each segment at the first marker after its entropy data.
        # The receiver adds EOI when rendering a prefix, including the last scan.
        if count < 2:
            raise ValueError("Expected multiple Web progressive JPEG scans")
        return tuple(end - start for start, end in zip((0, *offsets), offsets))
    if profile is ScanProfile.PASSTHROUGH:
        if count not in (7, 8) or len(jpeg) - offsets[0] <= 100:
            raise ValueError("Unsupported passthrough progressive JPEG")
        cuts = (offsets[0],)
    elif count == 9 and profile is ScanProfile.REENCODED_HIGH_QUALITY:
        cuts = (offsets[0], offsets[2], offsets[7])
    elif count == 8:
        cuts = (offsets[0], offsets[5], offsets[6])
    else:
        raise ValueError("Unsupported reencoded progressive JPEG")
    edges = (0, *cuts, len(jpeg))
    return tuple(end - start for start, end in zip(edges, edges[1:]))


def _upload_chunk_sizes(lengths: tuple[int, ...], actual_total: int) -> tuple[int, ...]:
    """Oyg uses Pyp(null, scans), then consumes the final chunk through EOF."""
    aligned = boundary = 0
    starts = [0]
    for length in lengths:
        boundary += length
        if boundary > aligned:
            aligned = (boundary + 15) // 16 * 16
            starts.append(aligned)
    edges = (*starts[:-1], actual_total)
    return tuple(end - start for start, end in zip(edges, edges[1:]))


def image_integrity(
    jpeg: bytes,
    ciphertext: bytes,
    media_key: bytes,
    *,
    profile: ScanProfile,
    encrypted_total: int | None,
) -> ProgressiveImageIntegrity:
    """Derive progressive fields only after authenticating the exact JPEG/blob pair."""
    _bounded_bytes(ciphertext, "Ciphertext")
    if type(media_key) is not bytes or len(media_key) != 32:
        raise ValueError("Media key must be exactly 32 bytes")
    lengths = jpeg_scan_lengths(jpeg, profile=profile)
    if encrypted_total is not None and (
        type(encrypted_total) is not int or encrypted_total != len(ciphertext)
    ):
        raise ValueError("Known encrypted total must equal the actual blob size")
    if len(ciphertext) != (len(jpeg) // 16 + 1) * 16 + 10:
        raise media.IntegrityError("Encrypted size does not match JPEG length")
    plain = media.decrypt(
        ciphertext, media_key, "image",
        plaintext_hash=media.sha(jpeg), encrypted_hash=media.sha(ciphertext), length=len(jpeg),
    )
    if not compare_digest(jpeg, plain):
        raise media.IntegrityError("JPEG and encrypted object differ")
    sizes = (_upload_chunk_sizes(lengths, len(ciphertext))
             if profile is ScanProfile.WEB or encrypted_total is None else scan_chunk_sizes(lengths))
    if len(sizes) != len(lengths):
        raise ValueError("Scan grouping collapses after encrypted alignment")
    tags = media.sidecar(ciphertext, media_key, "image", sizes=sizes)
    mid = media.sha(jpeg[:sum(lengths[:3])]) if len(lengths) == 4 and profile is not ScanProfile.WEB else None
    return ProgressiveImageIntegrity(lengths, sizes, tags, mid)


__all__ = [
    "ProgressiveImageIntegrity", "ScanProfile", "image_integrity", "jpeg_dimensions",
    "jpeg_scan_lengths",
]
