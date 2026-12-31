"""Database engine, migrations and helpers."""
from __future__ import annotations

import logging
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from typing import Callable, Iterator

from sqlalchemy import event, inspect, text
from sqlalchemy.engine import Connection
from sqlalchemy.pool import NullPool
from sqlmodel import Session, SQLModel, create_engine

from app.config import settings
from app.models import Activity, AppSetting

log = logging.getLogger("runbook.db")

# Portal-wide settings that can be changed live from the UI. The value is stored in the AppSetting table
# and overrides the config.toml boot default, so a choice made in the app survives a restart.
CONCURRENCY_KEY = "max_concurrent_jobs"
MAX_CONCURRENCY = 20   # a sane ceiling, whatever is asked for
TIME_LIMIT_KEY = "max_job_hours"
TIME_LIMITS = {0: "No limit", 1: "1 hour", 2: "2 hours", 4: "4 hours", 8: "8 hours", 12: "12 hours", 24: "24 hours",
               48: "48 hours"}

settings.database.parent.mkdir(parents=True, exist_ok=True)
engine = create_engine(
    f"sqlite:///{settings.database}",
    connect_args={"check_same_thread": False, "timeout": 30},
    # No connection pool. SQLAlchemy's default QueuePool caps live connections at 15 (5 + 10 overflow),
    # and that ceiling is the wrong fit for this app on SQLite. The job-runner threads, the dispatcher and
    # the browser's pollers and live-log streams all open sessions at once, and because WAL still serialises
    # writers, a connection waiting on the write lock holds its pooled slot for up to busy_timeout (30s). A
    # burst of concurrent writers on slow disk (e.g. a Docker bind mount) can therefore pin all 15 slots for
    # 30s, and every further query fails with "QueuePool limit ... reached, connection timed out". A SQLite
    # connection is cheap to open and pooling buys it nothing, so NullPool just opens one per checkout and
    # closes it on return: no ceiling to exhaust. Writers still serialise, but they wait on SQLite's own lock
    # (busy_timeout) rather than deadlocking on connection checkout. The connect-time PRAGMAs below run on
    # every new connection, which is exactly what we want.
    poolclass=NullPool,
)


@event.listens_for(engine, "connect")
def _sqlite_pragmas(dbapi_connection, _record) -> None:
    """Set SQLite up for the one-writer-many-readers access this app has.

    The job runner thread commits (job state, findings, services) at the same time as web requests
    read and write. SQLite's default rollback journal takes a database-wide lock for every write, so
    a reader and the runner can collide and raise "database is locked" even within the connect-time
    timeout. WAL lets readers run while a write is in progress, which removes almost all of that
    contention; busy_timeout then makes the rare remaining writer-writer overlap wait rather than
    fail. Both are set on every new connection (SQLite keeps journal_mode per database file, but
    setting it again is cheap and harmless). synchronous=NORMAL is the safe, recommended pairing with
    WAL: durable across application crashes, and only at risk from an OS-level crash or power loss,
    which for this tool's data is an acceptable trade for the speed.
    """
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=30000")
        cursor.execute("PRAGMA synchronous=NORMAL")
    finally:
        cursor.close()


# --- migrations ------------------------------------------------------------------
#
# RunBook updates an existing database automatically when it starts, in two ways:
#
# 1. New columns. When a field is added to a model in app/models.py, add_missing_columns() adds
#    the column to existing databases, filled with the field's default (or empty) for old rows.
#    Nothing else is needed for this common case.
#
# 2. Numbered migrations. Anything else (renaming or removing a column, changing data) goes in
#    MIGRATIONS below as a function that receives a database connection. Append new ones with
#    the next number and never edit or reorder one that has been released. The number of the
#    last migration applied is kept in SQLite's user_version, and a copy of the database is saved
#    as <database>.bak-<time> before any numbered migration runs.

MIGRATIONS: list[tuple[int, str, Callable[[Connection], None]]] = [
    # (1, "describe the change", lambda conn: conn.execute(text("..."))),
]


def _default_sql(column) -> str:
    """A DEFAULT clause for adding a column to existing rows."""
    default = column.default
    if default is not None and getattr(default, "is_scalar", False):
        value = default.arg
        if isinstance(value, bool):
            return f" DEFAULT {int(value)}"
        if isinstance(value, (int, float)):
            return f" DEFAULT {value}"
        if isinstance(value, str):
            return " DEFAULT '" + value.replace("'", "''") + "'"
    if column.nullable:
        return ""   # optional fields stay empty (NULL) for existing rows, meaning "not set yet"
    python_type = None
    try:
        python_type = column.type.python_type
    except NotImplementedError:
        pass
    if python_type is str:
        return " DEFAULT ''"
    if python_type in (int, float, bool):
        return " DEFAULT 0"
    return ""   # dates and times: left empty (NULL) for existing rows


def add_missing_columns(connection: Connection) -> list[str]:
    """Add columns that exist in the models but not yet in the database. Returns what was added."""
    added = []
    inspector = inspect(connection)
    existing_tables = set(inspector.get_table_names())
    for table in SQLModel.metadata.sorted_tables:
        if table.name not in existing_tables:
            continue   # create_all() makes new tables complete
        present = {c["name"] for c in inspector.get_columns(table.name)}
        for column in table.columns:
            if column.name in present:
                continue
            col_type = column.type.compile(dialect=connection.dialect)
            connection.execute(text(
                f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {col_type}{_default_sql(column)}'))
            added.append(f"{table.name}.{column.name}")
    return added


def copy_database(dest) -> None:
    """A complete copy of the live database, made with SQLite's backup API. Copying the file alone would miss
    whatever is still in the write-ahead log (runbook.db-wal)."""
    os.close(os.open(dest, os.O_WRONLY | os.O_CREAT, 0o600))    # it holds client data: only this user may read it
    source = sqlite3.connect(settings.database, timeout=30)
    try:
        target = sqlite3.connect(dest)
        try:
            source.backup(target)
        finally:
            target.close()
    finally:
        source.close()


def run_migrations() -> list[str]:
    """Bring the database up to date. Safe to run on every start."""
    applied = []
    with engine.begin() as connection:
        applied += [f"added column {c}" for c in add_missing_columns(connection)]
    if not MIGRATIONS:
        return applied
    with engine.connect() as connection:
        current = connection.execute(text("PRAGMA user_version")).scalar() or 0
    pending = [m for m in sorted(MIGRATIONS) if m[0] > current]
    if not pending:
        return applied
    if settings.database.exists():
        backup = settings.database.with_name(f"{settings.database.name}.bak-{datetime.now():%Y%m%d-%H%M%S}")
        copy_database(backup)
        applied.append(f"backed up the database to {backup}")
    for number, description, migrate in pending:
        with engine.begin() as connection:
            migrate(connection)
            connection.execute(text(f"PRAGMA user_version = {int(number)}"))
        applied.append(f"migration {number}: {description}")
    return applied


def init_db() -> None:
    """Create any missing tables, then apply migrations."""
    SQLModel.metadata.create_all(engine)
    for change in run_migrations():
        log.warning("Database updated: %s", change)


# --- helpers ---------------------------------------------------------------------

def get_session() -> Iterator[Session]:
    with Session(engine) as session:
        yield session


@contextmanager
def session_scope() -> Iterator[Session]:
    with Session(engine) as session:
        yield session


@contextmanager
def one_transaction() -> Iterator[Session]:
    """A session whose changes are saved together or not at all. commit() inside the block only writes to the
    open transaction, which is committed when the block ends without an error."""
    with engine.connect() as connection:
        with connection.begin():
            with Session(bind=connection, join_transaction_mode="rollback_only") as session:
                yield session
                session.commit()


def log_activity(session: Session, engagement_id: int | None, action: str, detail: str = "") -> None:
    """Record an entry in the activity log (the evidence trail of what was done and when).
    engagement_id None means an app-wide event, shown on the App activity page."""
    session.add(Activity(engagement_id=engagement_id, action=action, detail=detail))
    session.commit()


# --- portal-wide settings --------------------------------------------------------

def get_app_setting(session: Session, key: str, default: str | None = None) -> str | None:
    row = session.get(AppSetting, key)
    return row.value if row else default


def set_app_setting(session: Session, key: str, value) -> None:
    row = session.get(AppSetting, key) or AppSetting(key=key)
    row.value = str(value)
    session.add(row)
    session.commit()


def clamp_concurrency(value) -> int:
    try:
        return max(1, min(MAX_CONCURRENCY, int(value)))
    except (TypeError, ValueError):
        return settings.max_concurrent_jobs


def load_runtime_settings() -> None:
    """Apply UI-set overrides (from the database) on top of the config.toml boot defaults. Called once
    at startup, after init_db()."""
    with session_scope() as session:
        stored = get_app_setting(session, CONCURRENCY_KEY)
        limit = get_app_setting(session, TIME_LIMIT_KEY)
    if stored is not None:
        settings.max_concurrent_jobs = clamp_concurrency(stored)
    if limit is not None and limit.isdigit() and int(limit) in TIME_LIMITS:
        settings.max_job_hours = int(limit)
