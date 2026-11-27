"""Pure bounded file phase for a media reservation; never accesses a database."""

import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from whatsapp_e2ee.media_files import FileBudgetExceeded, MediaFile, encrypt_file, hash_file


@dataclass(frozen=True)
class FilePreparation:
    path: Path
    media_key: bytes = field(repr=False)
    kind: str
    length: int
    plaintext_hash: bytes
    ready: MediaFile | None = field(default=None, repr=False)


def materialize_file(source, plan):
    """Verify an existing cache or atomically publish a newly encrypted file."""
    if plan.ready is not None:
        try:
            size, digest = hash_file(
                plan.path, maximum_bytes=(plan.length // 16 + 1) * 16 + 10
            )
        except (FileNotFoundError, FileBudgetExceeded):
            pass
        else:
            if (
                digest == plan.ready.encrypted_hash
                and size == (plan.ready.length // 16 + 1) * 16 + 10
            ):
                return plan.ready
    fd, temporary = tempfile.mkstemp(prefix=".wa-job-", dir=plan.path.parent)
    os.close(fd)
    try:
        value = encrypt_file(
            source,
            temporary,
            plan.kind,
            media_key=plan.media_key,
            maximum_bytes=plan.length,
        )
        if value.length != plan.length or value.plaintext_hash != plan.plaintext_hash:
            raise ValueError("Source changed while preparing media")
        os.replace(temporary, plan.path)
        return MediaFile(
            value.media_key,
            value.kind,
            value.length,
            value.plaintext_hash,
            value.encrypted_hash,
            plan.path,
        )
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


__all__ = ['FilePreparation', 'materialize_file']
