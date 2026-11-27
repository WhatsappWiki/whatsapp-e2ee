"""SQLite reference backend for protocol regression tests."""

from whatsapp_e2ee.store import SignalStore


class SQLiteStore(SignalStore):
    def _get(self, kind, id):
        with self.db.atomic() as c:
            return c.execute(
                "SELECT value,flag FROM records WHERE owner=? AND kind=? AND space=? AND id=?",
                (self.owner, kind, self._space(kind), id),
            ).fetchone()

    def _put(self, kind, id, value, flag=0):
        with self.db.atomic() as c:
            c.execute(
                "INSERT INTO records VALUES(?,?,?,?,?,?) ON CONFLICT(owner,kind,space,id) DO UPDATE SET value=excluded.value,flag=excluded.flag",
                (self.owner, kind, self._space(kind), id, value, flag),
            )

    def _remove(self, kind, id):
        with self.db.atomic() as c:
            c.execute(
                "DELETE FROM records WHERE owner=? AND kind=? AND space=? AND id=?",
                (self.owner, kind, self._space(kind), id),
            )

    def record_ids(self, kind):
        with self.db.atomic() as c:
            rows = c.execute(
                "SELECT id FROM records WHERE owner=? AND kind=? AND space=?",
                (self.owner, kind, self._space(kind)),
            ).fetchall()
        return [row[0] for row in rows]

    def get_prepared(self, id):
        with self.db.atomic() as c:
            return c.execute(
                "SELECT fingerprint,value FROM outbox WHERE owner=? AND id=?",
                (self.owner, id),
            ).fetchone()

    def save_prepared(self, id, fingerprint, raw, request):
        with self.db.atomic() as c:
            c.execute(
                "INSERT INTO outbox(owner,id,fingerprint,value) VALUES(?,?,?,?)",
                (self.owner, id, fingerprint, raw),
            )
            self._put("prepared-request", id, request)

    def mark_submitted(self, id):
        with self.db.atomic() as c:
            c.execute(
                "UPDATE outbox SET state='submitted' WHERE owner=? AND id=? AND state='prepared'",
                (self.owner, id),
            )

    def get_received(self, id):
        with self.db.atomic() as c:
            return c.execute(
                "SELECT fingerprint,value FROM inbox WHERE owner=? AND id=?",
                (self.owner, id),
            ).fetchone()

    def save_received(self, id, fingerprint, raw):
        with self.db.atomic() as c:
            c.execute("INSERT INTO inbox VALUES(?,?,?,?)", (self.owner, id, fingerprint, raw))
            c.execute(
                "INSERT INTO events(owner,id,value) VALUES(?,?,?)", (self.owner, id, raw)
            )

    def pending_events(self):
        with self.db.atomic() as c:
            return c.execute(
                "SELECT id,value FROM events WHERE owner=? AND done=0 ORDER BY rowid",
                (self.owner,),
            ).fetchall()

    def acknowledge_event(self, id):
        with self.db.atomic() as c:
            c.execute("UPDATE events SET done=1 WHERE owner=? AND id=?", (self.owner, id))


__all__ = ["SQLiteStore"]
