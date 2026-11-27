"""Temporary-file reservation and commit boundaries, no network or device."""

import sqlite3

import pytest

from whatsapp_e2ee.database import Database
from whatsapp_e2ee.sqlite_store import SQLiteStore
from whatsapp_e2ee.media_files import hash_file
from whatsapp_e2ee.media_jobs import MediaJobs
from whatsapp_e2ee.media_preparation import materialize_file


def test_materialize_source_mutation_and_foreign_finish_do_not_delete_ready(tmp_path):
    db = Database(tmp_path / "state.db")
    jobs = MediaJobs(SQLiteStore(db, "owner"))
    cache = tmp_path / "cache"
    cache.mkdir()
    source = tmp_path / "source"
    source.write_bytes(b"authorized source")
    old = jobs.prepare_file("old", source, "document", cache)
    old_bytes = old.path.read_bytes()
    size, digest = hash_file(source)
    plan = jobs.reserve_file("new", "document", cache, size, digest)
    source.write_bytes(b"mutated source")
    with pytest.raises(ValueError, match="changed"):
        materialize_file(source, plan)
    assert not plan.path.exists() and old.path.read_bytes() == old_bytes
    assert jobs.store._get("media-file", "new") is None
    assert jobs.store._get("media-state", "new")[0] == b"preparing"
    with pytest.raises(ValueError):
        jobs.finish_file("new", plan, old)
    assert old.path.read_bytes() == old_bytes and (not plan.path.exists())
    db.close()


@pytest.mark.parametrize("failure", ["closed", "commit"])
def test_finish_db_failure_preserves_recoverable_file_not_ready(
    tmp_path, monkeypatch, failure
):
    db = Database(tmp_path / "state.db")
    jobs = MediaJobs(SQLiteStore(db, "owner"))
    cache = tmp_path / "cache"
    cache.mkdir()
    source = tmp_path / "source"
    source.write_bytes(b"valid data")
    ready = jobs.prepare_file("old", source, "document", cache)
    previous = ready.path.read_bytes()
    size, digest = hash_file(source)
    plan = jobs.reserve_file("new", "document", cache, size, digest)
    value = materialize_file(source, plan)
    saved = value.path.read_bytes()
    if failure == "closed":
        db.close()
    else:
        original = jobs.store._put

        def put(kind, *args, **kw):
            if kind == "media-file":
                raise sqlite3.OperationalError("synthetic commit failure")
            return original(kind, *args, **kw)

        monkeypatch.setattr(jobs.store, "_put", put)
    with pytest.raises(sqlite3.Error):
        jobs.finish_file("new", plan, value)
    assert value.path.read_bytes() == saved and ready.path.read_bytes() == previous
    if failure != "closed":
        db.close()
    reopened = MediaJobs(SQLiteStore(Database(tmp_path / "state.db"), "owner"))
    try:
        assert reopened.store._get("media-file", "new") is None
        assert reopened.store._get("media-state", "new")[0] == b"preparing"
        final = reopened.prepare_file("new", source, "document", cache)
        assert final.path.read_bytes() == saved and final.media_key == value.media_key
    finally:
        reopened.store.db.close()


def test_growth_stops_read_at_first_excess_byte_and_no_cache_publish(
    tmp_path, monkeypatch
):
    import builtins
    import io

    from whatsapp_e2ee.media_files import encrypt_file

    source = tmp_path / "source"
    source.write_bytes(b"x" * 200000)
    original = builtins.open
    read_sizes = []
    bytes_read = 0

    class Counted(io.BytesIO):
        def read(self, n=-1):
            nonlocal bytes_read
            read_sizes.append(n)
            chunk = super().read(n)
            bytes_read += len(chunk)
            return chunk

    def opened(path, *args, **kw):
        if path == source:
            return Counted(b"x" * 200000)
        return original(path, *args, **kw)

    monkeypatch.setattr(builtins, "open", opened)
    with pytest.raises(ValueError, match="budget"):
        hash_file(source, maximum_bytes=100000)
    assert bytes_read == 100001 and max(read_sizes) <= 65536
    bytes_read = 0
    read_sizes.clear()
    target = tmp_path / "target"
    target.write_bytes(b"previous correct data")
    with pytest.raises(ValueError, match="budget"):
        encrypt_file(source, target, "document", maximum_bytes=100000)
    assert bytes_read == 100001 and max(read_sizes) <= 65536
    assert target.read_bytes() == b"previous correct data"
    assert not list(tmp_path.glob(".wa-media-*"))


def test_ready_oversize_cache_rebuild_is_bounded_and_preserves_original_result(
    tmp_path,
):
    db = Database(tmp_path / "state.db")
    jobs = MediaJobs(SQLiteStore(db, "owner"))
    source = tmp_path / "source"
    source.write_bytes(b"valid source")
    value = jobs.prepare_file("job", source, "document", tmp_path / "cache")
    original = value.path.read_bytes()
    with value.path.open("ab") as f:
        f.write(b"corrupt appended data")
    assert jobs.prepare_file("job", source, "document", tmp_path / "cache") == value
    assert value.path.read_bytes() == original
    db.close()
