"""Migrations: an older database gains new columns, and numbered migrations run once, after a backup."""
import sqlite3

import pytest
from sqlalchemy import create_engine, text

from app import db
from app.config import settings


@pytest.fixture
def old_database(tmp_path, monkeypatch):
    """Point the app at a database made by an 'older version' that lacks some columns."""
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE engagement (id INTEGER PRIMARY KEY, name VARCHAR NOT NULL, client VARCHAR NOT NULL, "
                "start_date DATE NOT NULL, end_date DATE NOT NULL, notes VARCHAR NOT NULL, created_at DATETIME NOT NULL)")
    con.execute("INSERT INTO engagement VALUES (1, 'Old', 'ACME', '2026-01-01', '2026-01-05', '', '2026-01-01 09:00:00')")
    con.commit()
    con.close()
    engine = create_engine(f"sqlite:///{path}")
    monkeypatch.setattr(db, "engine", engine)
    monkeypatch.setattr(settings, "database", path)
    return path, engine


def columns(engine, table):
    with engine.connect() as conn:
        return {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})"))}


def test_missing_columns_are_added_with_defaults(old_database):
    path, engine = old_database
    db.init_db()
    assert {"proxy", "results_dir"} <= columns(engine, "engagement")
    assert "job" in {r[0] for r in engine.connect().execute(text("SELECT name FROM sqlite_master"))}
    with engine.connect() as conn:
        row = conn.execute(text("SELECT name, proxy, results_dir FROM engagement")).one()
    assert tuple(row) == ("Old", "", "")
    with engine.connect() as conn:   # engagements from before engagement types are Web application
        assert conn.execute(text("SELECT kind FROM engagement")).scalar() == "web"
    # Running again changes nothing
    assert db.run_migrations() == []


def test_existing_data_loads_through_the_models(old_database):
    from sqlmodel import Session
    from app.models import Engagement
    path, engine = old_database
    db.init_db()
    with Session(engine) as session:
        engagement = session.get(Engagement, 1)
        assert engagement.name == "Old" and engagement.proxy == ""


def test_numbered_migrations_run_once_after_backup(old_database, monkeypatch):
    path, engine = old_database
    calls = []

    def add_note(conn):
        calls.append(1)
        conn.execute(text("UPDATE engagement SET notes = 'migrated'"))

    monkeypatch.setattr(db, "MIGRATIONS", [(1, "fill notes", add_note)])
    db.init_db()
    db.init_db()
    assert calls == [1]
    with engine.connect() as conn:
        assert conn.execute(text("PRAGMA user_version")).scalar() == 1
        assert conn.execute(text("SELECT notes FROM engagement")).scalar() == "migrated"
    assert list(path.parent.glob("old.db.bak-*"))


def test_new_optional_columns_stay_empty_for_existing_rows(tmp_path, monkeypatch):
    """probe_live must be NULL ('not probed yet') for old services, not 0 ('no response')."""
    path = tmp_path / "old_services.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE service (id INTEGER PRIMARY KEY, engagement_id INTEGER NOT NULL, job_id INTEGER NOT NULL, "
                "host VARCHAR NOT NULL, port INTEGER NOT NULL, protocol VARCHAR NOT NULL, name VARCHAR NOT NULL, "
                "product VARCHAR NOT NULL, version VARCHAR NOT NULL, tls BOOLEAN NOT NULL, url VARCHAR NOT NULL, "
                "in_scope BOOLEAN NOT NULL, discovered_at DATETIME NOT NULL)")
    con.execute("INSERT INTO service VALUES (1, 1, 1, 'h', 80, 'tcp', 'http', '', '', 0, 'http://h', 1, '2026-01-01')")
    con.commit()
    con.close()
    engine = create_engine(f"sqlite:///{path}")
    monkeypatch.setattr(db, "engine", engine)
    monkeypatch.setattr(settings, "database", path)
    db.init_db()
    with engine.connect() as conn:
        row = conn.execute(text("SELECT probe_live, probe_status, probe_title, probed_at FROM service")).one()
    assert tuple(row) == (None, None, "", None)


# --- connection pool: SQLite must not sit behind a bounded QueuePool ----------------------------
#
# The field crash was sqlalchemy.exc.TimeoutError: "QueuePool limit of size 5 overflow 10 reached".
# Under WAL, writers still serialise, and a connection waiting on the write lock holds its pooled slot
# for up to busy_timeout (30s); a burst of concurrent writers can pin all 15 slots and every further
# query times out. NullPool removes the ceiling.
import threading

from sqlalchemy.pool import NullPool
from sqlmodel import Session, text


def test_engine_uses_nullpool():
    assert isinstance(db.engine.pool, NullPool), "SQLite engine must use NullPool, not a bounded QueuePool"


def test_many_overlapping_connections_do_not_exhaust():
    """Hold more simultaneous sessions than the old pool (5 + 10 = 15) allowed. With NullPool they all
    open; a bounded QueuePool would block the 16th checkout until it timed out and raised TimeoutError."""
    count = 25
    ready = threading.Barrier(count + 1, timeout=30)
    release = threading.Event()
    errors: list[Exception] = []

    def worker() -> None:
        try:
            with Session(db.engine) as session:
                session.exec(text("SELECT 1"))
                ready.wait()            # all workers hold a live connection at the same moment
                release.wait(timeout=30)
                session.exec(text("SELECT 1"))
        except Exception as exc:        # noqa: BLE001 - the point is to catch pool TimeoutError
            errors.append(exc)
            try:
                ready.wait()
            except threading.BrokenBarrierError:
                pass

    threads = [threading.Thread(target=worker) for _ in range(count)]
    for thread in threads:
        thread.start()
    try:
        ready.wait()                    # proves all 25 connections were checked out together
    finally:
        release.set()
    for thread in threads:
        thread.join(timeout=30)
    assert not errors, f"opening {count} overlapping connections failed: {errors[0]!r}"
