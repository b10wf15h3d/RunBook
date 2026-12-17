"""Database engine and helpers."""
from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from sqlmodel import Session, SQLModel, create_engine

from app.config import settings
from app.models import Activity

settings.database.parent.mkdir(parents=True, exist_ok=True)
engine = create_engine(
    f"sqlite:///{settings.database}",
    connect_args={"check_same_thread": False, "timeout": 30},
)


def init_db() -> None:
    SQLModel.metadata.create_all(engine)


def get_session() -> Iterator[Session]:
    with Session(engine) as session:
        yield session


@contextmanager
def session_scope() -> Iterator[Session]:
    with Session(engine) as session:
        yield session


def log_activity(session: Session, engagement_id: int | None, action: str, detail: str = "") -> None:
    """Record an entry in the activity log (the evidence trail of what was done and when)."""
    session.add(Activity(engagement_id=engagement_id, action=action, detail=detail))
    session.commit()
