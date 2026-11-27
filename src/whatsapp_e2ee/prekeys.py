"""Explicit local prekey inventory; no automatic publication or key rotation.

The allocator never wraps or reuses consumed IDs. Active signed-key selection is
an explicit persistent pointer, not a guess based on ID or insertion order.
"""

import hashlib
from dataclasses import dataclass

from protocol_tree_node import Node
from signal_protocol import Curve, KeyHelper, PreKeyBundle, PreKeyRecord

from whatsapp_e2ee.stanza import one
from whatsapp_e2ee.store import key


@dataclass(frozen=True)
class PreKeyDigest:
    registration_id: int
    key_type: int
    signed_prekey_id: int
    prekey_ids: tuple[int, ...]
    digest: bytes
    pq_ids: tuple[int, ...] | None = None
    last_resort_id: int | None = None


def _digest_field(node, size):
    if node.attrs or node.children is not None or node.data is None or len(node.data) != size:
        raise ValueError("Invalid prekey digest field: " + node.tag)
    return node.data


def _digest_ids(node):
    if node.attrs or node.data is not None or any(item.tag != "id" for item in node.children or ()):
        raise ValueError("Invalid prekey digest ID list")
    return tuple(int.from_bytes(_digest_field(item, 3), "big") for item in node.children or ())


def read_prekey_digest(node):
    allowed = {"registration", "type", "skey", "list", "hash", "pq_list", "pq_last_resort_key"}
    if (node.tag != "digest" or node.attrs or node.data is not None
            or any(item.tag not in allowed for item in node.children or ())):
        raise ValueError("Invalid prekey digest")

    def nested_id(tag, *, required):
        parent = one(node, tag, required=required)
        if parent is None:
            return None
        if parent.attrs or parent.data is not None or len(parent.children or ()) != 1:
            raise ValueError("Invalid prekey digest ID container: " + tag)
        return int.from_bytes(_digest_field(one(parent, "id", required=True), 3), "big")

    last_resort = nested_id("pq_last_resort_key", required=False)
    pq_list = one(node, "pq_list")
    return PreKeyDigest(
        int.from_bytes(_digest_field(one(node, "registration", required=True), 4), "big"),
        _digest_field(one(node, "type", required=True), 1)[0],
        nested_id("skey", required=True),
        _digest_ids(one(node, "list", required=True)),
        _digest_field(one(node, "hash", required=True), 32 if last_resort is not None else 20),
        _digest_ids(pq_list) if pq_list is not None else None,
        last_resort,
    )


def classic_prekey_hash(identity, signed_public, signature, prekey_publics):
    digest = hashlib.sha1(identity + signed_public + signature)
    for public in prekey_publics:
        digest.update(public)
    return digest.digest()


def classic_prekey_digest_node(registration_id, signed_prekey_id, prekey_ids, digest):
    return Node("digest", children=(
        Node("registration", data=registration_id.to_bytes(4, "big")),
        Node("type", data=b"\x05"),
        Node("skey", children=(Node("id", data=signed_prekey_id.to_bytes(3, "big")),)),
        Node("list", children=tuple(Node("id", data=id.to_bytes(3, "big")) for id in prekey_ids)),
        Node("hash", data=digest),
    ))


class PreKeys:
    def __init__(self, client):
        self.client, self.store = client, client.store

    def _allocate(self, kind):
        row = self.store._get("key-next", kind)
        candidate = int(row[0]) if row else 1
        if candidate < 1:
            raise ValueError("Invalid local prekey allocation cursor; explicit recovery required")
        while candidate < 0xFFFFFF and (
            self.store._get(kind, str(candidate)) is not None
            or self.store._get("key-retired", key(kind, candidate)) is not None
        ):
            candidate += 1
        if candidate >= 0xFFFFFF:
            raise ValueError("Local prekey ID space exhausted; explicit migration required")
        self.store._put("key-next", kind, str(candidate + 1).encode())
        return candidate

    def generate(self, count):
        if type(count) is not int or not 1 <= count <= 1000:
            raise ValueError("Prekey batch must contain 1..1000 keys")
        with self.store.db.atomic():
            ids = []
            for _ in range(count):
                id = self._allocate("pre")
                self.store.store_pre_key(id, PreKeyRecord(id, Curve.generate_key_pair()))
                ids.append(id)
            return tuple(ids)

    def rotate_signed(self):
        with self.store.db.atomic():
            id = self._allocate("signed")
            record = KeyHelper.generate_signed_pre_key(self.store.get_identity_key_pair(), id)
            self.store.store_signed_pre_key(id, record)
            self.store._put("key-active", "signed", str(id).encode())
            return id

    def generate_kem(self, key_type, *, last_resort=False):
        with self.store.db.atomic():
            id = self._allocate("kem")
            record = KeyHelper.generate_kyber_pre_key(
                self.store.get_identity_key_pair(), id, key_type=key_type, last_resort=last_resort
            )
            self.store.store_kyber_pre_key(id, record)
            return id

    def bundle(self, *, pre_key_id=None, kem_id=None):
        """Public material only. Exporting does not consume a one-time key."""
        with self.store.db.atomic():
            row = self.store._get("key-active", "signed")
            if row is None:
                raise ValueError("No active signed prekey; explicitly create one")
            signed_id = int(row[0])
            signed = self.store.load_signed_pre_key(signed_id)
            pre = self.store.load_pre_key(pre_key_id) if pre_key_id is not None else None
            if signed.id != (signed_id & 0xFFFFFFFF) or (
                pre is not None and pre.id != (pre_key_id & 0xFFFFFFFF)
            ):
                raise ValueError("Prekey record ID does not match its storage slot")
            identity = self.store.get_identity_key_pair().public_key
            if not Curve.verify_signature(
                identity.public_key, signed.key_pair.public_key.serialize(), signed.signature
            ):
                raise ValueError("Signed prekey signature does not match the local identity")
            kwargs = {}
            if kem_id is not None:
                kem = self.store.load_kyber_pre_key(kem_id)
                if kem.id != (kem_id & 0xFFFFFFFF):
                    raise ValueError("KEM prekey record ID does not match its storage slot")
                if not Curve.verify_signature(
                    identity.public_key, kem.key_pair.public_key.serialize(), kem.signature
                ):
                    raise ValueError("KEM prekey signature does not match the local identity")
                kwargs = dict(
                    kyber_pre_key_id=kem.id,
                    kyber_pre_key=kem.key_pair.public_key,
                    kyber_pre_key_signature=kem.signature,
                )
            return PreKeyBundle(
                self.store.get_local_registration_id(),
                self.client.address.device_id,
                pre.id if pre else None,
                pre.key_pair.public_key if pre else None,
                signed.id,
                signed.key_pair.public_key,
                signed.signature,
                identity,
                **kwargs,
            )


__all__ = ["PreKeyDigest", "PreKeys", "classic_prekey_digest_node", "classic_prekey_hash", "read_prekey_digest"]
