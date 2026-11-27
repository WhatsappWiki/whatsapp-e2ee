"""Synthetic primitive checks; real captured compatibility is separate."""

import hashlib
import hmac

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from whatsapp_e2ee.message_secret import decrypt_edit, derive_edit_key, encrypt_edit

ARGS = dict(secret=bytes(range(32)), target_message_id="PARENT",
            target_sender_jid="123@lid", sender_jid="456@lid")
IV = bytes(range(12))


def test_hkdf_exact_info_order_zero_salt_and_first_block_counter():
    prk = hmac.digest(bytes(32), ARGS["secret"], "sha256")
    expected = hmac.digest(prk, b"PARENT123@lid456@lidMessage Edit\x01", "sha256")
    assert derive_edit_key(**ARGS) == expected
    assert hashlib.sha256(expected).digest() != expected


def test_gcm_uses_no_aad_and_appends_sixteen_byte_tag():
    key = derive_edit_key(**ARGS)
    expected = AESGCM(key).encrypt(IV, b"controlled-plaintext", b"")
    raw = encrypt_edit(b"controlled-plaintext", iv=IV, **ARGS)
    assert raw == expected
    assert len(raw) == len(b"controlled-plaintext") + 16
    assert decrypt_edit(raw, iv=IV, **ARGS) == b"controlled-plaintext"
    for args in (dict(ARGS, sender_jid="different@lid"),
                 dict(ARGS, target_message_id="OTHER"),
                 dict(ARGS, target_sender_jid="other@lid")):
        with pytest.raises(InvalidTag):
            decrypt_edit(raw, iv=IV, **args)
    with pytest.raises(InvalidTag):
        decrypt_edit(raw[:-1] + bytes([raw[-1] ^ 1]), iv=IV, **ARGS)


@pytest.mark.parametrize("secret", [b"", bytes(31), bytes(33), bytearray(32)])
def test_invalid_secret_rejected(secret):
    with pytest.raises(ValueError):
        derive_edit_key(**dict(ARGS, secret=secret))


@pytest.mark.parametrize("iv", [b"", bytes(11), bytes(13), bytearray(12)])
def test_invalid_iv_rejected(iv):
    with pytest.raises(ValueError):
        encrypt_edit(b"x", iv=iv, **ARGS)


def test_input_presence_and_tag_validation():
    with pytest.raises(ValueError):
        derive_edit_key(**dict(ARGS, sender_jid=""))
    with pytest.raises(ValueError):
        decrypt_edit(b"short", iv=IV, **ARGS)
    with pytest.raises(TypeError):
        encrypt_edit("text", iv=IV, **ARGS)
