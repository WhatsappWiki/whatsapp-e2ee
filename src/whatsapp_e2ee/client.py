"""Offline message preparation: durable ciphertext before transport dispatch."""

import base64
import json
import secrets

from signal_protocol import (
    WHATSAPP,
    WhatsAppGroupCipher,
    WhatsAppSessionBuilder,
    WhatsAppSessionCipher,
)
from signal_protocol.groups import GroupSessionBuilder, SenderKeyName, SenderKeyRecord
from signal_protocol.store import Direction

from whatsapp_e2ee import payload
from whatsapp_e2ee.outbox import Outbox
from whatsapp_e2ee.packets import Conflict, Packet, digest
from whatsapp_e2ee.receiving import MessageReceiver
from whatsapp_e2ee.store import key


class Client:
    def __init__(self, store, address):
        self.store, self.address = store, address
        with store.db.atomic():
            binding = key(address.name, address.device_id).encode()
            old = store._get("local", "address")
            if old is not None and old[0] != binding:
                raise ValueError("Local store belongs to another device")
            store._put("local", "address", binding)

    def _prepared(self, id, request, producer):
        return Outbox(self.store).prepare(id, request, producer)

    def _pairwise_store(self, store):
        if store is None:
            return self.store
        if store.db is not self.store.db or store.owner != self.store.owner or store.bucket != self.store.bucket:
            raise ValueError("Pairwise session store must share the current device and transaction")
        return store

    def prepare_direct(self, id, targets, *, bundles=None):
        """targets maps canonical SignalProtocolAddress to business protobuf bytes."""
        if not targets:
            raise ValueError("No recipient devices")
        ordered = sorted(targets.items(), key=lambda item: (item[0].name, item[0].device_id))
        request = key(
            "direct",
            self.store.space,
            [(a.name, a.device_id, base64.b64encode(b).decode()) for a, b in ordered],
        ).encode()

        def produce():
            for address, raw in ordered:
                yield self._encrypt_direct(address, raw, bundles)

        return self._prepared(id, request, produce)

    def _encrypt_direct(self, address, raw, bundles, *, store=None):
        store = self.store if store is None else store
        payload.parse(raw)
        if not store.contains_session(address):
            if bundles is None or address not in bundles:
                raise ValueError("Missing recipient prekey bundle")
            bundle = bundles[address]
            if bundle.device_id != address.device_id:
                raise ValueError("Bundle device mismatch")
            WhatsAppSessionBuilder(store, address).process(bundle)
        message = WhatsAppSessionCipher(store, address).encrypt(raw)
        store.validate_session_identity(address, Direction.SENDING)
        return Packet(
            address.name,
            address.device_id,
            {2: "msg", 3: "pkmsg"}[message.type],
            message.serialize(),
        )

    def prepare_group_delivery(
        self,
        id,
        group,
        raw,
        recipients,
        *,
        bundles=None,
        snapshot_revision=None,
        force_distribution=(),
        sender_key_scope=None,
        pairwise_store=None,
    ):
        """Freeze a recipient snapshot. Distribution is prepared, not receipt-confirmed.

        Pending outbox batches must be retried in order. Keep the persisted
        original batch: a later chain checkpoint alone cannot recover an earlier
        missing message key.
        """
        pairwise = self._pairwise_store(pairwise_store)
        if pairwise.space != self.store.space and (group != "status@broadcast" or sender_key_scope is None):
            raise ValueError("A separate pairwise session scope requires a Status audience")
        recipients = sorted(set(recipients), key=lambda a: (a.name, a.device_id))
        if not recipients:
            raise ValueError("No group recipient devices")
        forced = set(force_distribution)
        if not forced.issubset(recipients):
            raise ValueError("Forced distribution device is not a recipient")
        request = key(
            "group-delivery",
            snapshot_revision,
            self.store.space,
            group,
            self.store.bucket,
            [(a.name, a.device_id) for a in recipients],
            base64.b64encode(raw).decode(),
            sorted((a.name, a.device_id) for a in forced),
            *([sender_key_scope] if sender_key_scope is not None else []),
            *([pairwise.space] if pairwise.space != self.store.space else []),
        ).encode()

        def produce():
            payload.parse(raw)
            scope = group if sender_key_scope is None else sender_key_scope
            name = SenderKeyName(scope, self.address)
            d = GroupSessionBuilder(self.store, profile=WHATSAPP).create(name)
            wrapped = payload.distribution(group, d.serialize())
            for address in recipients:
                marker = key(
                    scope,
                    self.address.name,
                    self.address.device_id,
                    self.store.bucket,
                    d.id,
                    self.store.space,
                    (self.store._get("group-generation", key(scope, self.store.bucket)) or (b"0",))[
                        0
                    ].hex(),
                    address.name,
                    address.device_id,
                )
                if address in forced or self.store._get("distribution-prepared", marker) is None:
                    yield self._encrypt_direct(address, wrapped, bundles, store=pairwise)
                    self.store._put("distribution-prepared", marker, id.encode())
            yield Packet(
                group,
                0,
                "skmsg",
                WhatsAppGroupCipher(self.store, name).encrypt(raw),
                group,
            )

        return self._prepared(id, request, produce)

    def invalidate_distributions(self, group, recipients=None):
        """Invalidate only local prepared markers; never delete remote sessions."""
        targets = None if recipients is None else {(a.name, a.device_id) for a in recipients}
        with self.store.db.atomic():
            removed = 0
            for marker in self.store.record_ids("distribution-prepared"):
                values = json.loads(marker)
                if (
                    len(values) == 9
                    and values[:4]
                    == [group, self.address.name, self.address.device_id, self.store.bucket]
                    and values[5] == self.store.space
                    and (targets is None or tuple(values[-2:]) in targets)
                ):
                    self.store._remove("distribution-prepared", marker)
                    removed += 1
            return removed

    def prepare_status_retry(self, id, recipient, count, registration_id, *, bundle=None, pairwise_store=None,
                             refresh_session=False, verified_viewer_device=False):
        """Re-encrypt a saved Status and its SenderKey distribution to one original device."""
        pairwise = self._pairwise_store(pairwise_store)
        group = "status@broadcast"
        if type(count) is not int or not 1 <= count <= 4:
            raise ValueError("Invalid Status retry count")
        with self.store.db.atomic():
            saved = self.store._get("prepared-request", "!status:" + id)
            original = json.loads(saved[0]) if saved else ()
            if (len(original) not in (8, 9, 10) or original[0] != "group-delivery"
                    or original[2:5] != [self.store.space, group, self.store.bucket]
                    or ([recipient.name, recipient.device_id] not in original[5]
                        and not (verified_viewer_device and recipient.device_id
                                 and [recipient.name, 0] in original[5]))):
                raise ValueError("Original Status recipient checkpoint unavailable")
            raw = base64.b64decode(original[6], validate=True)
            attempt = key("status-retry", id, recipient.name, recipient.device_id, count)
            request = key(pairwise.space, attempt, registration_id, *([True] if refresh_session else [])).encode()

            def produce():
                state = pairwise.load_session(recipient).session_state if pairwise.contains_session(recipient) else None
                if refresh_session or count > 1 or state is None or state.remote_registration_id != registration_id:
                    if (bundle is None or bundle.registration_id != registration_id
                            or bundle.device_id != recipient.device_id):
                        raise ValueError("Status retry requires a verified current prekey bundle")
                    old_base = state.alice_base_key if state is not None else None
                    WhatsAppSessionBuilder(pairwise, recipient).process(bundle)
                    if old_base == pairwise.load_session(recipient).session_state.alice_base_key:
                        raise ValueError("Status retry requires a fresh Alice base key")
                message = payload.parse(raw)
                scope = original[8] if len(original) >= 9 else group
                name = SenderKeyName(scope, self.address)
                distribution = GroupSessionBuilder(self.store, profile=WHATSAPP).create(name)
                message.sender_key_distribution_message.group_id = group
                message.sender_key_distribution_message.distribution = distribution.serialize()
                yield self._encrypt_direct(recipient, message.SerializeToString(), None, store=pairwise)

            packet, = self._prepared(attempt, request, produce)
            return packet, raw

    def distribution_payload(self, group):
        with self.store.db.atomic():
            name = SenderKeyName(group, self.address)
            d = GroupSessionBuilder(self.store, profile=WHATSAPP).create(name)
            return payload.distribution(group, d.serialize())

    def rotate_group(self, group):
        """Explicit rotation primitive; membership policy belongs to the caller."""
        with self.store.db.atomic():
            self.store.store_sender_key(
                SenderKeyName(group, self.address), SenderKeyRecord(profile=WHATSAPP)
            )
            self.store._put(
                "group-generation", key(group, self.store.bucket), secrets.token_bytes(16)
            )
            return self.distribution_payload(group)

    def prepare_group(self, id, group, raw, *, sender_key_scope=None):
        request = key("group", group, self.store.bucket, base64.b64encode(raw).decode(),
                      *([sender_key_scope] if sender_key_scope is not None else [])).encode()

        def produce():
            payload.parse(raw)
            name = SenderKeyName(group if sender_key_scope is None else sender_key_scope, self.address)
            GroupSessionBuilder(self.store, profile=WHATSAPP).create(name)
            yield Packet(
                group,
                0,
                "skmsg",
                WhatsAppGroupCipher(self.store, name).encrypt(raw),
                group,
            )

        return self._prepared(id, request, produce)

    def receive(
        self,
        id,
        sender,
        packet,
        *,
        expected_group=None,
        own_device=False,
        expected_destination=None,
        content_slot="message",
        retry_count=0,
        pairwise_store=None,
    ):
        return MessageReceiver(self.store, self.address).receive(
            id,
            sender,
            packet,
            expected_group=expected_group,
            own_device=own_device,
            expected_destination=expected_destination,
            content_slot=content_slot,
            retry_count=retry_count,
            pairwise_store=self._pairwise_store(pairwise_store),
        )

    def pending_events(self):
        return self.store.pending_events()

    def acknowledge_event(self, id):
        self.store.acknowledge_event(id)


__all__ = ["Client", "Conflict", "Packet", "digest"]
