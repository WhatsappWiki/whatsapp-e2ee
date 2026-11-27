"""Message Edit's second encryption layer, separate from Signal transport.

Recovered from HA8/H8a/1lU in the inspected APK. The caller supplies the
authenticated parent identity, operation actor, original secret and fresh IV.
This module does not resolve PN/LID aliases, authorize an edit, generate an IV,
or select the outer protobuf/stanza wrapper.
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def _derive_key(secret, target_message_id, target_sender_jid, sender_jid, label):
    if not isinstance(secret, bytes) or len(secret) != 32:
        raise ValueError("Original message secret must contain 32 bytes")
    parts = (target_message_id, target_sender_jid, sender_jid)
    if any(not isinstance(part, str) or not part for part in parts):
        raise ValueError("Explicit target ID, target sender and actor are required")
    info = ("".join(parts) + label).encode("utf-8")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=bytes(32), info=info).derive(secret)


def derive_edit_key(secret, *, target_message_id, target_sender_jid, sender_jid):
    return _derive_key(secret, target_message_id, target_sender_jid, sender_jid, "Message Edit")


def derive_reaction_key(secret, *, target_message_id, target_sender_jid, sender_jid):
    return _derive_key(secret, target_message_id, target_sender_jid, sender_jid, "Enc Reaction")


def _iv(iv):
    if not isinstance(iv, bytes) or len(iv) != 12:
        raise ValueError("Message Edit IV must contain 12 bytes")
    return iv


def encrypt_edit(plaintext, *, secret, iv, target_message_id, target_sender_jid, sender_jid):
    """Return ciphertext followed by its 16-byte tag using explicit input IV."""
    if not isinstance(plaintext, bytes):
        raise TypeError("Plaintext must be bytes")
    key = derive_edit_key(secret, target_message_id=target_message_id,
                          target_sender_jid=target_sender_jid, sender_jid=sender_jid)
    return AESGCM(key).encrypt(_iv(iv), plaintext, None)


def decrypt_edit(ciphertext, *, secret, iv, target_message_id, target_sender_jid, sender_jid):
    """Authenticate/decrypt bytes; successful crypto is not edit authorization."""
    if not isinstance(ciphertext, bytes) or len(ciphertext) < 16:
        raise ValueError("Ciphertext must include its 16-byte tag")
    key = derive_edit_key(secret, target_message_id=target_message_id,
                          target_sender_jid=target_sender_jid, sender_jid=sender_jid)
    return AESGCM(key).decrypt(_iv(iv), ciphertext, None)


__all__ = ["derive_edit_key", "derive_reaction_key", "encrypt_edit", "decrypt_edit"]
