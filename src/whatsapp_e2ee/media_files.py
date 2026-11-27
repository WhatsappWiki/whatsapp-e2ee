"""Bounded-memory file cryptography and durable authenticated range assembly.

Only a fully verified result is published. Private temporary plaintext may exist
while a full-file stream is being authenticated; it is never returned as success.
"""

import hashlib
import hmac
import json
import os
import secrets
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from whatsapp_e2ee.media import IntegrityError, chunks, decrypt_chunk, derive
from whatsapp_e2ee.store import key

BLOCK = 65536


class FileBudgetExceeded(ValueError):
    """A source changed beyond the caller's bounded file phase."""



@contextmanager
def atomic_output(destination):
    destination = Path(destination)
    fd, temporary = tempfile.mkstemp(prefix=".wa-media-", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            yield out
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, destination)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


@dataclass(frozen=True)
class MediaFile:
    media_key: bytes
    kind: str
    length: int
    plaintext_hash: bytes
    encrypted_hash: bytes
    path: Path


def _file_chunks(source, maximum_bytes):
    if maximum_bytes is not None and (type(maximum_bytes) is not int or maximum_bytes < 0):
        raise ValueError("Invalid file read budget")
    size = 0
    while raw := source.read(BLOCK if maximum_bytes is None else min(BLOCK, maximum_bytes-size+1)):
        size += len(raw)
        if maximum_bytes is not None and size > maximum_bytes:
            raise FileBudgetExceeded("File exceeds its reserved byte budget")
        yield raw


def encrypt_file(source, destination, kind, *, media_key=None, maximum_bytes=None):
    root = secrets.token_bytes(32) if media_key is None else bytes(media_key)
    iv, aes, mac_key = derive(root, kind)
    cipher = Cipher(algorithms.AES(aes), modes.CBC(iv)).encryptor()
    padder = padding.PKCS7(128).padder()
    plain_hash, enc_hash = hashlib.sha256(), hashlib.sha256()
    mac = hmac.new(mac_key, iv, "sha256")
    size = 0
    with open(source, "rb") as source_file, atomic_output(destination) as out:

        def write_cipher(raw):
            out.write(raw)
            enc_hash.update(raw)
            mac.update(raw)

        for raw in _file_chunks(source_file, maximum_bytes):
            size += len(raw)
            plain_hash.update(raw)
            write_cipher(cipher.update(padder.update(raw)))
        write_cipher(cipher.update(padder.finalize()) + cipher.finalize())
        tag = mac.digest()[:10]
        out.write(tag)
        enc_hash.update(tag)
    return MediaFile(root, kind, size, plain_hash.digest(), enc_hash.digest(), Path(destination))


def decrypt_file(
    source, destination, media_key, kind, *, plaintext_hash, encrypted_hash, length=None
):
    iv, aes, mac_key = derive(media_key, kind)
    cipher = Cipher(algorithms.AES(aes), modes.CBC(iv)).decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    plain_hash, enc_hash = hashlib.sha256(), hashlib.sha256()
    mac = hmac.new(mac_key, iv, "sha256")
    total, size, pending = 0, 0, b""
    with open(source, "rb") as source_file, atomic_output(destination) as out:

        def write_plain(raw):
            nonlocal size
            size += len(raw)
            out.write(raw)
            plain_hash.update(raw)

        while raw := source_file.read(BLOCK):
            total += len(raw)
            enc_hash.update(raw)
            pending += raw
            # Keep the final MAC and any partial block out of CBC.
            count = max(0, (len(pending) - 10) // 16 * 16)
            encrypted, pending = pending[:count], pending[count:]
            mac.update(encrypted)
            write_plain(unpadder.update(cipher.update(encrypted)))
        if total < 26 or len(pending) != 10:
            raise IntegrityError("Invalid encrypted length")
        if not hmac.compare_digest(enc_hash.digest(), encrypted_hash):
            raise IntegrityError("Encrypted hash mismatch")
        if not hmac.compare_digest(mac.digest()[:10], pending):
            raise IntegrityError("MAC mismatch")
        try:
            write_plain(unpadder.update(cipher.finalize()) + unpadder.finalize())
        except ValueError as e:
            raise IntegrityError("Invalid padding") from e
        if not hmac.compare_digest(plain_hash.digest(), plaintext_hash):
            raise IntegrityError("Plaintext hash mismatch")
        if length is not None and size != length:
            raise IntegrityError("Plaintext length mismatch")
    return size


class RangeDownload:
    """Persistent chunk cache. Caller supplies bytes; no HTTP is performed.

    A job ID is permanently bound to its descriptor. Each accepted chunk is
    authenticated before storage. Finalization verifies main MAC and both hashes.
    """

    def __init__(self, store, id):
        if not isinstance(id, str) or not id:
            raise ValueError("A nonempty string range job ID is required")
        self.store, self.id = store, id

    def initialize(
        self, media_key, kind, *, total, sidecar, plaintext_hash, encrypted_hash, length, sizes=None
    ):
        derive(media_key, kind)
        layout = chunks(total, sizes)
        if (
            len(sidecar) != 10 * len(layout)
            or len(plaintext_hash) != 32
            or len(encrypted_hash) != 32
        ):
            raise ValueError("Invalid range descriptor")
        if type(length) is not int or length < 0 or (length // 16 + 1) * 16 + 10 != total:
            raise ValueError("Invalid plaintext length")
        raw = json.dumps(
            dict(
                media_key=media_key.hex(),
                kind=kind,
                total=total,
                sidecar=sidecar.hex(),
                plaintext_hash=plaintext_hash.hex(),
                encrypted_hash=encrypted_hash.hex(),
                length=length,
                sizes=[n for _, n in layout],
            ),
            sort_keys=True,
        ).encode()
        with self.store.db.atomic():
            old = self.store._get("range-job", self.id)
            if old and old[0] != raw:
                raise ValueError("Range job already bound to another descriptor")
            self.store._put("range-job", self.id, raw)

    def _spec(self):
        row = self.store._get("range-job", self.id)
        if row is None:
            raise KeyError(self.id)
        return json.loads(row[0])

    def _verify_chunk(self, spec, index, data):
        decrypt_chunk(
            data,
            bytes.fromhex(spec["media_key"]),
            spec["kind"],
            total=spec["total"],
            index=index,
            sidecar_bytes=bytes.fromhex(spec["sidecar"]),
            sizes=spec["sizes"],
        )

    def missing(self, *, index=None):
        """Return required ranges, removing any cache entries that fail authentication.

        An optional index limits inspection to one chunk for a single GET.
        """
        with self.store.db.atomic():
            s = self._spec()
            layout = chunks(s["total"], s["sizes"])
            if index is not None and (type(index) is not int or not 0 <= index < len(layout)):
                raise IntegrityError("Invalid range index")
            required = []
            for i in range(len(layout)) if index is None else (index,):
                chunk_id = key(self.id, i)
                old = self.store._get("range-chunk", chunk_id)
                if old:
                    try:
                        self._verify_chunk(s, i, old[0])
                    except IntegrityError:
                        self.store._remove("range-chunk", chunk_id)
                    else:
                        continue
                start, n = layout[i]
                required.append((i, max(0, start - 16), start + n - 1))
            return required

    def accept(self, index, data):
        with self.store.db.atomic():
            s = self._spec()
            self._verify_chunk(s, index, data)
            id = key(self.id, index)
            old = self.store._get("range-chunk", id)
            if old and old[0] != data:
                try:
                    self._verify_chunk(s, index, old[0])
                except IntegrityError:
                    pass  # Authenticated fresh bytes can repair a corrupt cache entry.
                else:
                    raise IntegrityError("Conflicting authenticated range")
            self.store._put("range-chunk", id, data)

    def finalize(self, destination):
        # The descriptor and accepted chunks are immutable, so file I/O need not
        # hold the write transaction. Finalization is repeatable after a crash.
        self.store.db.require_no_transaction()
        s = self._spec()
        if self.missing():
            raise IntegrityError("Incomplete download")
        fd, tmp = tempfile.mkstemp(prefix=".wa-encrypted-", dir=Path(destination).parent)
        try:
            with os.fdopen(fd, "wb") as out:
                for i in range(len(s["sizes"])):
                    row = self.store._get("range-chunk", key(self.id, i))
                    if row is None:
                        raise IntegrityError("Missing cached chunk")
                    self._verify_chunk(s, i, row[0])
                    out.write(row[0][16:] if i else row[0])
            decrypt_file(
                tmp,
                destination,
                bytes.fromhex(s["media_key"]),
                s["kind"],
                plaintext_hash=bytes.fromhex(s["plaintext_hash"]),
                encrypted_hash=bytes.fromhex(s["encrypted_hash"]),
                length=s["length"],
            )
        finally:
            os.unlink(tmp)


def hash_file(path, *, maximum_bytes=None):
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as source:
        for raw in _file_chunks(source, maximum_bytes):
            size += len(raw)
            digest.update(raw)
    return size, digest.digest()


def sidecar_file(path, media_key, kind, *, sizes=None):
    """Compute sidecar with bounded memory, including the main MAC10 tail."""
    total = Path(path).stat().st_size
    layout = chunks(total, sizes)
    iv, _, mac_key = derive(media_key, kind)
    result = bytearray()
    previous = iv
    with open(path, "rb") as source:
        for _, size in layout:
            mac = hmac.new(mac_key, previous, "sha256")
            tail = b""
            remaining = size
            while remaining:
                raw = source.read(min(remaining, BLOCK))
                if not raw:
                    raise IntegrityError("Encrypted file changed or truncated")
                mac.update(raw)
                tail = (tail + raw)[-16:]
                remaining -= len(raw)
            result.extend(mac.digest()[:10])
            previous = tail
        if source.read(1):
            raise IntegrityError("Encrypted file grew during sidecar generation")
    return bytes(result)


__all__ = [
    "BLOCK",
    "FileBudgetExceeded",
    "atomic_output",
    "MediaFile",
    "encrypt_file",
    "decrypt_file",
    "RangeDownload",
    "hash_file",
    "sidecar_file",
]
