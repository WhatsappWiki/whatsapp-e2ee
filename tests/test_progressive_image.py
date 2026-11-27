import hashlib
import hmac
import io
import random
import re
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from PIL import Image

from whatsapp_e2ee import progressive_image
from whatsapp_e2ee.media import IntegrityError
from whatsapp_e2ee.progressive_image import (
    ScanProfile,
    image_integrity,
    jpeg_dimensions,
    jpeg_scan_lengths,
)

KEY = bytes(range(32))


def make_progressive(scans):
    # Controlled encoder without user APP metadata. Only this reference fixture
    # uses marker signature search. Offsets are recorded before inserting traps.
    bitmap = Image.frombytes("RGB", (96, 80), random.Random(431).randbytes(96 * 80 * 3))
    with io.BytesIO() as stream:
        bitmap.save(stream, "JPEG", progressive=True, quality=82, restart_marker_blocks=4)
        encoded = stream.getvalue()
    starts = [match.start() for match in re.finditer(b"\xff\xda", encoded)]
    assert len(starts) == 10
    end = starts[scans]
    jpeg = encoded[:end] + b"\xff\xd9"
    with Image.open(io.BytesIO(jpeg)) as decoded:
        assert decoded.info["progressive"] and decoded.size == (96, 80)
        decoded.load()
    return jpeg, (*starts[1:scans], end)


def lengths_at(total, cuts):
    return tuple(right - left for left, right in zip((0, *cuts), (*cuts, total)))


def reference_crypto(plain, scan_lengths):
    prk = hmac.digest(bytes(32), KEY, "sha256")
    previous, blocks = b"", []
    for index in range(1, 4):
        previous = hmac.digest(prk, previous + b"WhatsApp Image Keys" + bytes([index]), "sha256")
        blocks.append(previous)
    key_material = b"".join(blocks)
    iv, aes, mac = key_material[:16], key_material[16:48], key_material[48:80]
    pad = 16 - len(plain) % 16
    cbc = Cipher(algorithms.AES(aes), modes.CBC(iv)).encryptor()
    encrypted = cbc.update(plain + bytes([pad]) * pad) + cbc.finalize()
    blob = encrypted + hmac.digest(mac, iv + encrypted, "sha256")[:10]
    boundaries = tuple(
        (sum(scan_lengths[:n]) + 15) // 16 * 16 for n in range(1, len(scan_lengths))
    )
    cuts = (0, *boundaries, len(blob))
    tags = b"".join(
        hmac.digest(mac, (iv if not a else blob[a - 16:a]) + blob[a:b], "sha256")[:10]
        for a, b in zip(cuts, cuts[1:])
    )
    prefix = hashlib.sha256(plain[:sum(scan_lengths[:3])]).digest() if len(scan_lengths) == 4 else None
    return blob, lengths_at(len(blob), boundaries), tags, prefix


class ProgressiveImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jpeg7, cls.offsets7 = make_progressive(7)
        cls.jpeg8, cls.offsets8 = make_progressive(8)
        cls.jpeg9, cls.offsets9 = make_progressive(9)

    def test_web_scan_markers_end_entropy_and_exclude_eoi(self):
        bitmap = Image.frombytes("RGB", (320, 240), random.Random(431).randbytes(320 * 240 * 3))
        with io.BytesIO() as stream:
            bitmap.save(stream, "JPEG", progressive=True, quality=86)
            jpeg = stream.getvalue()
        boundaries = []
        for marker in re.finditer(b"\xff\xda", jpeg):
            header_size = int.from_bytes(jpeg[marker.end():marker.end() + 2], "big")
            after_header = marker.end() + header_size
            marker_offset = re.search(b"\xff[\xc4\xda\xd9]", jpeg[after_header:]).start()
            boundaries.append(after_header + marker_offset)
        lengths = tuple(end - start for start, end in zip((0, *boundaries), boundaries))
        self.assertEqual(len(lengths), 10)
        self.assertEqual(sum(lengths), len(jpeg) - 2)
        self.assertEqual(jpeg_scan_lengths(jpeg, profile=ScanProfile.WEB), lengths)
        self.assertEqual(jpeg_dimensions(jpeg), bitmap.size)
        blob, sizes, tags, _ = reference_crypto(jpeg, lengths)
        result = image_integrity(jpeg, blob, KEY, profile=ScanProfile.WEB, encrypted_total=len(blob))
        self.assertEqual(result.encrypted_chunk_sizes, sizes)
        self.assertEqual(result.scans_sidecar, tags)
        self.assertIsNone(result.mid_quality_file_sha256)

    def check_reference(self, jpeg, cuts, profile):
        expected = lengths_at(len(jpeg), cuts)
        self.assertEqual(jpeg_scan_lengths(jpeg, profile=profile), expected)
        blob, sizes, tags, prefix = reference_crypto(jpeg, expected)
        for total in (None, len(blob)):
            result = image_integrity(jpeg, blob, KEY, profile=profile, encrypted_total=total)
            self.assertEqual((result.scan_lengths, result.encrypted_chunk_sizes,
                              result.scans_sidecar, result.mid_quality_file_sha256),
                             (expected, sizes, tags, prefix))
        self.assertLess(len(blob), 2 * 1024 * 1024)

    def test_eight_scan_uses_ordinary_cut_table_for_either_reencode_profile(self):
        cuts = tuple(self.offsets8[i] for i in (0, 5, 6))
        for profile in (ScanProfile.REENCODED, ScanProfile.REENCODED_HIGH_QUALITY):
            self.check_reference(self.jpeg8, cuts, profile)

    def test_nine_scan_uses_high_quality_cut_table(self):
        self.check_reference(self.jpeg9, tuple(self.offsets9[i] for i in (0, 2, 7)),
                             ScanProfile.REENCODED_HIGH_QUALITY)
        with self.assertRaisesRegex(ValueError, "Unsupported reencoded"):
            jpeg_scan_lengths(self.jpeg9, profile=ScanProfile.REENCODED)

    def test_passthrough_seven_and_eight_have_no_mid_sha(self):
        for jpeg, offsets in ((self.jpeg7, self.offsets7), (self.jpeg8, self.offsets8)):
            self.check_reference(jpeg, offsets[:1], ScanProfile.PASSTHROUGH)
        with self.assertRaisesRegex(ValueError, "Unsupported passthrough"):
            jpeg_scan_lengths(self.jpeg9, profile=ScanProfile.PASSTHROUGH)

    def test_app_segments_stuffing_restarts_and_ff_fill_do_not_split_scans(self):
        self.assertIn(b"\xff\x00", self.jpeg8)
        self.assertIsNotNone(re.search(b"\xff[\xd0-\xd7]", self.jpeg8))
        contents = b"metadata\xff\xda\xff\xd9\xff\xc2"
        app = b"\xff\xe2" + (len(contents) + 2).to_bytes(2, "big") + contents
        cut = self.offsets8[0]
        jpeg = self.jpeg8[:2] + app + self.jpeg8[2:cut] + b"\xff" + self.jpeg8[cut:]
        self.check_reference(jpeg, tuple(self.offsets8[i] + len(app) + 1 for i in (0, 5, 6)),
                             ScanProfile.REENCODED)

    def test_bound_pair_rejects_wrong_key_changed_cipher_and_other_signed_image(self):
        profile = ScanProfile.REENCODED
        scans = lengths_at(len(self.jpeg8), tuple(self.offsets8[i] for i in (0, 5, 6)))
        blob, *_ = reference_crypto(self.jpeg8, scans)
        modified = self.jpeg8[:12] + bytes([self.jpeg8[12] ^ 1]) + self.jpeg8[13:]
        self.assertEqual(jpeg_scan_lengths(modified, profile=profile), scans)
        other, *_ = reference_crypto(modified, scans)
        for bad_blob, bad_key in (
            (blob, bytes(32)),
            (bytes([blob[0] ^ 1]) + blob[1:], KEY),
            (blob[:-1] + bytes([blob[-1] ^ 1]), KEY),
            (other, KEY),
        ):
            with self.subTest(case=(bad_blob == other, bad_key == KEY)):
                with self.assertRaises(IntegrityError):
                    image_integrity(self.jpeg8, bad_blob, bad_key, profile=profile,
                                    encrypted_total=None)

    def test_total_is_explicit_and_exact(self):
        scans = jpeg_scan_lengths(self.jpeg8, profile=ScanProfile.REENCODED)
        blob, *_ = reference_crypto(self.jpeg8, scans)
        for invalid in (True, len(blob) - 1, str(len(blob))):
            with self.assertRaisesRegex(ValueError, "Known encrypted total"):
                image_integrity(self.jpeg8, blob, KEY, profile=ScanProfile.REENCODED,
                                encrypted_total=invalid)
        with self.assertRaisesRegex(IntegrityError, "Encrypted size"):
            image_integrity(self.jpeg8, blob[:-16], KEY, profile=ScanProfile.REENCODED,
                            encrypted_total=None)

    def test_parser_rejects_incomplete_or_unsupported_format(self):
        profile = ScanProfile.REENCODED
        for wrong in (
            self.jpeg8[:-1], self.jpeg8 + b"extra", self.jpeg7,
            self.jpeg8.replace(b"\xff\xc2", b"\xff\xc0", 1),
            self.jpeg8[:2] + b"\xff\xe2\x00\x01" + self.jpeg8[2:],
        ):
            with self.assertRaises(ValueError):
                jpeg_scan_lengths(wrong, profile=profile)
        with self.assertRaisesRegex(ValueError, "Select"):
            jpeg_scan_lengths(self.jpeg8, profile="reencoded")
        with patch.object(progressive_image, "_MAX_OBJECT_BYTES", 40):
            with self.assertRaisesRegex(ValueError, "within 2 MiB"):
                jpeg_scan_lengths(self.jpeg8, profile=profile)

    def test_dimensions_come_from_the_sof2_frame(self):
        for jpeg in (self.jpeg7, self.jpeg8, self.jpeg9):
            with Image.open(io.BytesIO(jpeg)) as independent:
                self.assertEqual(jpeg_dimensions(jpeg), independent.size)
        with self.assertRaisesRegex(ValueError, "8-bit progressive frame"):
            sof2 = self.jpeg8.index(b"\xff\xc2")
            invalid = self.jpeg8[:sof2 + 5] + b"\x00\x00" + self.jpeg8[sof2 + 7:]
            jpeg_dimensions(invalid)


if __name__ == "__main__":
    unittest.main()
