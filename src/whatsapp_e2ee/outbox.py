"""Atomic preparation: ciphertext and protocol state commit together."""

import json

from whatsapp_e2ee.packets import Conflict, Packet, digest


class Outbox:
    def __init__(self, store):
        self.store = store

    def prepare(self, id, request, producer):
        if not isinstance(id, str) or not id:
            raise ValueError("A nonempty string message ID is required")
        fingerprint = digest(request)
        with self.store.db.atomic():
            row = self.store.get_prepared(id)
            if row:
                if row[0] != fingerprint:
                    raise Conflict("Message ID already bound to different content or targets")
                return tuple(Packet.from_dict(d) for d in json.loads(row[1]))
            packets = tuple(producer())
            raw = json.dumps([p.as_dict() for p in packets], separators=(",", ":")).encode()
            self.store.save_prepared(id, fingerprint, raw, request)
            return packets


__all__ = ["Outbox"]
