"""Settings, loaded from config.toml (or the file named in RUNBOOK_CONFIG)."""
from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

DEFAULT_WORDLIST_DIRS = [
    "/usr/share/seclists/Discovery/Web-Content",
    "/usr/share/wordlists/dirb",
    "/usr/share/wordlists/dirbuster",
]


@dataclass
class Settings:
    bind: str = "127.0.0.1"
    port: int = 8000
    results_dir: Path = BASE_DIR / "results"
    logs_dir: Path = BASE_DIR / "logs"         # RunBook's own logs (tool installs), kept apart from client evidence
    database: Path = BASE_DIR / "runbook.db"
    backup_dir: Path = BASE_DIR / "backups"     # backup zips (see app/backup.py)
    backup_keep: int = 10                       # newest manual backups kept; older ones are deleted
    wordlist_dirs: list[str] = field(default_factory=lambda: list(DEFAULT_WORDLIST_DIRS))
    # How many jobs may run at once, across different hosts. A single host is never scanned by two jobs
    # at once whatever this is set to, and a Nuclei (network) sweep always runs on its own, so the client
    # is never hit harder on any one target. This is the boot default; it can be changed live from the
    # Jobs tab (the UI value is stored in the database and takes precedence). See app/jobs.py.
    max_concurrent_jobs: int = 3
    # Hours any job may run before RunBook stops it, so a stuck tool doesn't hold its host for ever. 0: no limit.
    # Set on the Settings page and kept in the database.
    max_job_hours: int = 0


def _resolve(value: str, base: Path) -> Path:
    path = Path(value).expanduser()
    return path if path.is_absolute() else (base / path).resolve()


def load_settings() -> Settings:
    path = Path(os.environ.get("RUNBOOK_CONFIG", BASE_DIR / "config.toml"))
    settings = Settings()
    if not path.exists():
        return settings
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    base = path.resolve().parent
    if "bind" in data:
        settings.bind = str(data["bind"])
    if "port" in data:
        settings.port = int(data["port"])
    if "results_dir" in data:
        settings.results_dir = _resolve(data["results_dir"], base)
    if "logs_dir" in data:
        settings.logs_dir = _resolve(data["logs_dir"], base)
    if "database" in data:
        settings.database = _resolve(data["database"], base)
    if "backup_dir" in data:
        settings.backup_dir = _resolve(data["backup_dir"], base)
    if "backup_keep" in data:
        settings.backup_keep = max(1, int(data["backup_keep"]))
    if "max_concurrent_jobs" in data:
        settings.max_concurrent_jobs = max(1, int(data["max_concurrent_jobs"]))
    if "wordlist_dirs" in data:
        settings.wordlist_dirs = [str(p) for p in data["wordlist_dirs"]]
    return settings


settings = load_settings()

# Tools installed with pipx (such as shcheck) go in ~/.local/bin, which isn't always on PATH
# when RunBook is started. Add it so RunBook can find and run them.
_local_bin = str(Path.home() / ".local" / "bin")
if _local_bin not in os.environ.get("PATH", "").split(os.pathsep):
    os.environ["PATH"] = os.environ.get("PATH", "") + os.pathsep + _local_bin
# RunBook's own tools (runbook-webcheck) are in bin/ in the repository.
_own_bin = str(BASE_DIR / "bin")
if _own_bin not in os.environ.get("PATH", "").split(os.pathsep):
    os.environ["PATH"] = os.environ.get("PATH", "") + os.pathsep + _own_bin
