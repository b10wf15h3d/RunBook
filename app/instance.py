"""One RunBook at a time for each database.

At startup RunBook stops any tool the last one left running, and marks its jobs as failed. That is right after a
crash, but a second RunBook started by mistake would do it to the first one's scans. So before anything else,
RunBook takes a lock on <database>.lock. The system releases it when the process ends, however it ends.
"""
from __future__ import annotations

import fcntl
from typing import IO

from app.config import settings

_held: IO | None = None


class AlreadyRunning(RuntimeError):
    pass


def acquire() -> bool:
    """Take the lock. True if this call took it, False if this process already has it. Raises AlreadyRunning
    when another process has it."""
    global _held
    if _held is not None:
        return False
    path = settings.database.with_name(settings.database.name + ".lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(path, "a")      # tools don't inherit it: Python opens files close-on-exec
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        raise AlreadyRunning(f"RunBook is already running with this database ({settings.database}). Open it in your "
                             "browser, or stop it first with Ctrl+C in its terminal. Nothing was changed, and its "
                             "scans are still running.") from None
    _held = handle
    return True


def release() -> None:
    global _held
    if _held is not None:
        _held.close()
        _held = None
