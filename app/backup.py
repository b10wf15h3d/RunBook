"""Backups of RunBook's own data: the database and the evidence folders.

A backup is one zip in the backups folder (`backup_dir` in config.toml):

  manifest.json   what's in the backup: when, what kind, counts, where each job's evidence came from,
                  and the SHA-256 of every other file in the zip
  SHA256SUMS      the same hashes, for `sha256sum -c SHA256SUMS` after unzipping
  runbook.db      a consistent copy of the database, made with SQLite's backup API, so jobs writing
                  to it at the same moment can't leave it half-written
  evidence/<job id>/...   each job's evidence folder, for "Database and evidence" backups

Authentication profile values (session cookies, tokens, API keys) are left out unless asked for: the
copy of the database has them blanked and those profiles marked cleared, before it's hashed and zipped.

Restoring:
  * checks the backup first (manifest, the database's SHA-256 and SQLite integrity check, and the
    SHA-256 of every evidence file) and changes nothing if any check fails;
  * is refused while a job is queued or running, and pauses the queue while it runs;
  * backs up the current database first ("before restore"), so a restore can be undone;
  * puts each job's evidence back at its original path, or under results/restored-<time>/ when that
    path isn't available (an unmounted drive, another machine), and updates the restored database to
    match. Evidence files are only ever added: if a file already exists with different content, the
    restore stops before changing anything and lists it.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path, PurePosixPath

from sqlmodel import Session, func, select

from app.config import settings
from app.models import Engagement, Finding, Job

FORMAT = "runbook-backup"
FORMAT_VERSION = 1
PREFIXES = {"manual": "runbook-backup", "pre_restore": "runbook-before-restore"}
UPLOAD_PREFIX = "runbook-uploaded"
PRE_RESTORE_KEEP = 3
UPLOAD_RESERVE = 512 * 1024 * 1024   # free space left on the disk after an upload, at least
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.zip")
JOB_FOLDER_RE = re.compile(r"\d{4}-\d{2}-\d{2}_\d{6}_job\d+")
DB_NAME = "runbook.db"
STATE_FILE = ".verified.json"   # results of the last check of each backup


class BackupError(Exception):
    """A backup can't be made, read or restored. The message says why, for the page."""


# --- small helpers ------------------------------------------------------------------

def backup_dir() -> Path:
    folder = settings.backup_dir
    folder.mkdir(parents=True, exist_ok=True)
    try:
        folder.chmod(0o700)   # backups hold client data: only this user may read them
    except OSError:
        pass
    return folder


def backup_path(name: str) -> Path:
    """The path of a backup by its file name, refusing anything that isn't a plain file name in the folder."""
    if not NAME_RE.fullmatch(name or ""):
        raise BackupError("Not a backup name")
    path = backup_dir() / name
    if not path.is_file():
        raise BackupError(f"There's no backup called {name}")
    return path


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_member(zf: zipfile.ZipFile, name: str) -> str:
    digest = hashlib.sha256()
    with zf.open(name) as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_relative(rel: str) -> PurePosixPath:
    """A relative path from the zip, refusing anything that could land outside its folder."""
    path = PurePosixPath(rel)
    if not rel or path.is_absolute() or any(part in ("", ".", "..") for part in path.parts) or "\\" in rel:
        raise BackupError(f"Unsafe path in the backup: {rel}")
    return path


def _db_counts(db_file: Path) -> dict[str, int]:
    con = sqlite3.connect(db_file)
    try:
        counts = {}
        for key, table in (("engagements", "engagement"), ("jobs", "job"), ("findings", "finding")):
            try:
                counts[key] = con.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
            except sqlite3.Error:
                counts[key] = 0
        return counts
    finally:
        con.close()


def live_counts(session: Session) -> dict[str, int]:
    return {"engagements": session.exec(select(func.count()).select_from(Engagement)).one(),
            "jobs": session.exec(select(func.count()).select_from(Job)).one(),
            "findings": session.exec(select(func.count()).select_from(Finding)).one()}


def _snapshot_database(dest: Path) -> None:
    """A consistent copy of the live database, safe while jobs are writing to it."""
    src = sqlite3.connect(settings.database, timeout=30)
    try:
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()


def _strip_auth_values(db_file: Path, when: datetime) -> int:
    """Blank authentication profile values in a copy of the database. Returns how many were blanked."""
    con = sqlite3.connect(db_file)
    try:
        try:
            cur = con.execute(
                "UPDATE authprofile SET headers = '', cleared = 1, status = 'cleared', status_detail = ? "
                "WHERE headers != ''",
                (f"Header values were left out of the backup made on {when:%d %b %Y %H:%M}. Enter them again.",))
        except sqlite3.OperationalError:
            return 0   # no authprofile table
        con.commit()
        return cur.rowcount
    finally:
        con.close()


def _evidence_folders(db_file: Path) -> dict[int, dict]:
    """Every job with an evidence folder, from a copy of the database: {job id: {folder, engagement_id}}."""
    con = sqlite3.connect(db_file)
    try:
        rows = con.execute("SELECT id, engagement_id, folder FROM job WHERE folder != ''").fetchall()
    finally:
        con.close()
    return {job_id: {"folder": folder, "engagement_id": engagement_id} for job_id, engagement_id, folder in rows}


def _active_jobs(db_file: Path) -> list[str]:
    con = sqlite3.connect(db_file)
    try:
        return [f"Job #{i} {m} on {t}" for i, m, t in con.execute(
            "SELECT id, module, target FROM job WHERE status IN ('queued', 'running') ORDER BY id")]
    finally:
        con.close()


def _load_state() -> dict:
    try:
        return json.loads((backup_dir() / STATE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_state(state: dict) -> None:
    path = backup_dir() / STATE_FILE
    path.write_text(json.dumps(state, indent=1), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass


def _record_check(name: str, ok: bool, reason: str = "") -> None:
    state = _load_state()
    state[name] = {"ok": ok, "reason": reason, "at": datetime.now().isoformat(timespec="seconds")}
    _save_state(state)


# --- sizes, for the "Back up now" choices ---------------------------------------------

def _folder_size(folder: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(folder):
        for name in files:
            path = Path(root) / name
            if not path.is_symlink():
                try:
                    total += path.stat().st_size
                except OSError:
                    pass
    return total


def estimate(session: Session) -> dict:
    """Rough sizes of the two kinds of backup, and how many evidence roots there are."""
    folders = [Path(f) for f in session.exec(select(Job.folder).where(Job.folder != ""))]
    roots = {f.parent.parent for f in folders}
    evidence = sum(_folder_size(f) for f in folders if f.is_dir() and not f.is_symlink())
    try:
        db_size = settings.database.stat().st_size
    except OSError:
        db_size = 0
    return {"db": db_size, "evidence": evidence, "full": db_size + evidence, "roots": len(roots)}


# --- making a backup ---------------------------------------------------------------

@dataclass
class Created:
    name: str
    path: Path
    manifest: dict


def create_backup(kind: str = "manual", include_evidence: bool = True, include_auth: bool = False) -> Created:
    """Write a backup zip. kind is "manual" or "pre_restore"."""
    if kind not in PREFIXES:
        raise BackupError(f"Unknown kind of backup: {kind}")
    folder = backup_dir()
    now = datetime.now()
    name = f"{PREFIXES[kind]}_{now:%Y%m%d_%H%M%S}.zip"
    n = 1
    while (folder / name).exists():
        n += 1
        name = f"{PREFIXES[kind]}_{now:%Y%m%d_%H%M%S}-{n}.zip"
    final = folder / name
    partial = folder / f".{name}.partial"

    with tempfile.TemporaryDirectory(dir=folder, prefix=".snapshot-") as td:
        snap = Path(td) / DB_NAME
        _snapshot_database(snap)
        blanked = 0 if include_auth else _strip_auth_values(snap, now)
        con = sqlite3.connect(snap)
        try:
            user_version = con.execute("PRAGMA user_version").fetchone()[0]
        finally:
            con.close()
        active = _active_jobs(snap)
        evidence = _evidence_folders(snap) if include_evidence else {}

        hashes: dict[str, str] = {}
        skipped: list[str] = []
        old_umask = os.umask(0o077)
        try:
            with zipfile.ZipFile(partial, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
                zf.write(snap, DB_NAME)
                hashes[DB_NAME] = _sha256_file(snap)
                for job_id, info in sorted(evidence.items()):
                    job_folder = Path(info["folder"])
                    info["files"] = 0
                    if not job_folder.is_dir() or job_folder.is_symlink():
                        info["missing"] = True
                        continue
                    for root, dirs, files in os.walk(job_folder):
                        dirs.sort()
                        for fname in sorted(files):
                            path = Path(root) / fname
                            rel = path.relative_to(job_folder).as_posix()
                            if path.is_symlink() or not path.is_file():
                                skipped.append(f"{job_folder}/{rel}")
                                continue   # links are never followed, as in the export zip
                            member = f"evidence/{job_id}/{rel}"
                            digest = hashlib.sha256()
                            zinfo = zipfile.ZipInfo.from_file(path, member)
                            zinfo.compress_type = zipfile.ZIP_DEFLATED
                            with path.open("rb") as src, zf.open(zinfo, "w", force_zip64=True) as dst:
                                for chunk in iter(lambda: src.read(1 << 20), b""):
                                    digest.update(chunk)
                                    dst.write(chunk)
                            hashes[member] = digest.hexdigest()
                            info["files"] += 1
                manifest = {
                    "format": FORMAT, "format_version": FORMAT_VERSION,
                    "created": now.isoformat(timespec="microseconds"), "kind": kind,
                    "contents": "full" if include_evidence else "database",
                    "auth_values": include_auth, "auth_values_blanked": blanked,
                    "db_sha256": hashes[DB_NAME], "db_user_version": user_version,
                    "counts": _db_counts(snap),
                    "active_jobs": active,
                    "evidence": {str(k): v for k, v in sorted(evidence.items())},
                    "skipped_links": skipped,
                    "files": hashes,
                }
                zf.writestr("manifest.json", json.dumps(manifest, indent=1))
                zf.writestr("SHA256SUMS", "".join(f"{h}  {n}\n" for n, h in hashes.items()))
        except BaseException:
            partial.unlink(missing_ok=True)
            raise
        finally:
            os.umask(old_umask)
    partial.chmod(0o600)
    partial.rename(final)
    try:
        verify(final)
        _record_check(name, True)
    except BackupError as exc:
        _record_check(name, False, str(exc))
    prune()
    return Created(name, final, manifest)


def prune() -> list[str]:
    """Keep the newest backup_keep manual backups and PRE_RESTORE_KEEP before-restore ones."""
    removed = []
    folder = backup_dir()
    for kind, keep in (("manual", settings.backup_keep), ("pre_restore", PRE_RESTORE_KEEP)):
        files = sorted((p for p in folder.glob(f"{PREFIXES[kind]}_*.zip") if p.is_file()),
                       key=lambda p: (p.stat().st_mtime_ns, p.name), reverse=True)
        for path in files[max(keep, 1):]:
            path.unlink(missing_ok=True)
            removed.append(path.name)
    if removed:
        state = _load_state()
        for name in removed:
            state.pop(name, None)
        _save_state(state)
    return removed


# --- uploads ---------------------------------------------------------------------------
#
# A backup uploaded from the browser is outside input: it may have been edited, or made somewhere else.
# It's written to a hidden partial file, checked completely, and only then given a name in the folder.
# Uploading never restores: that's a separate step with its own dialog.

def free_space(path: Path | None = None) -> int:
    path = path or backup_dir()
    while not path.exists():
        path = path.parent
    return shutil.disk_usage(path).free


def check_upload_size(length: int | None) -> None:
    if length is None:
        raise BackupError("The upload didn't say how big it is")
    if length <= 0:
        raise BackupError("The file is empty")
    free = free_space()
    if length > free - UPLOAD_RESERVE:
        raise BackupError(f"Not enough free space: the file needs {length} bytes, and {free} are free "
                          f"(at least {UPLOAD_RESERVE // (1024 * 1024)} MB is kept free)")


def new_upload_file() -> Path:
    """A new, empty, private file to receive an upload."""
    folder = backup_dir()
    for _ in range(100):
        path = folder / f".upload-{os.urandom(8).hex()}.partial"
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            return path
        except FileExistsError:
            continue
    raise BackupError("Couldn't create a file for the upload")


def finish_upload(partial: Path, original_name: str) -> Created:
    """Check an uploaded file and keep it as a backup. Deletes it and raises BackupError if it isn't a
    sound RunBook backup."""
    try:
        manifest = verify(partial)
    except BackupError:
        partial.unlink(missing_ok=True)
        raise
    now = datetime.now()
    name = f"{UPLOAD_PREFIX}_{now:%Y%m%d_%H%M%S}.zip"
    n = 1
    while (backup_dir() / name).exists():
        n += 1
        name = f"{UPLOAD_PREFIX}_{now:%Y%m%d_%H%M%S}-{n}.zip"
    final = backup_dir() / name
    partial.chmod(0o600)
    partial.rename(final)
    state = _load_state()
    state[name] = {"ok": True, "reason": "", "at": now.isoformat(timespec="seconds"),
                   "uploaded": now.isoformat(timespec="seconds"),
                   "original_name": re.sub(r"[^\w .()-]", "_", original_name)[:200]}
    _save_state(state)
    return Created(name, final, manifest)


def clean_partials(max_age_hours: int = 24) -> None:
    """Remove uploads that were cut off and left behind."""
    cutoff = datetime.now().timestamp() - max_age_hours * 3600
    for path in backup_dir().glob(".upload-*.partial"):
        try:
            if path.stat().st_mtime < cutoff:
                path.unlink()
        except OSError:
            pass


# --- reading and checking ------------------------------------------------------------

def read_manifest(zf: zipfile.ZipFile) -> dict:
    try:
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
    except KeyError:
        raise BackupError("Not a RunBook backup (no manifest)")
    except ValueError:
        raise BackupError("The manifest can't be read")
    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
        raise BackupError("Not a RunBook backup (unknown manifest)")
    if manifest.get("format_version", 0) > FORMAT_VERSION:
        raise BackupError("Made by a newer RunBook. Update RunBook to restore it")
    return manifest


def verify(path: Path) -> dict:
    """Check a backup completely. Raises BackupError with the reason; returns the manifest."""
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise BackupError(f"Not a readable zip: {exc}")
    with zf:
        manifest = read_manifest(zf)
        all_names = zf.namelist()
        if len(all_names) != len(set(all_names)):
            raise BackupError("The zip has two files with the same name")
        names = set(all_names)
        files = manifest.get("files") or {}
        if DB_NAME not in names or files.get(DB_NAME) != manifest.get("db_sha256"):
            raise BackupError("The database is missing from the backup")
        for name in names:
            if name in ("manifest.json", "SHA256SUMS") or name.endswith("/"):
                continue
            if name not in files:
                raise BackupError(f"{name} is in the zip but not in the manifest")
        for name, expected in files.items():
            if name != DB_NAME:
                _safe_relative(name)
                if not name.startswith("evidence/"):
                    raise BackupError(f"Unexpected file in the backup: {name}")
            if name not in names:
                raise BackupError(f"{name} is listed in the manifest but missing from the zip")
            if _sha256_member(zf, name) != expected:
                what = "Database" if name == DB_NAME else name
                raise BackupError(f"{what}: SHA-256 doesn't match the manifest")
        for job_id, info in (manifest.get("evidence") or {}).items():
            if not str(job_id).isdigit() or not isinstance(info, dict):
                raise BackupError("The manifest's evidence list can't be read")
            folder = Path(str(info.get("folder", "")))
            if not folder.is_absolute() or not JOB_FOLDER_RE.fullmatch(folder.name) or ".." in folder.parts:
                raise BackupError(f"Unexpected evidence folder in the manifest: {folder}")
        with tempfile.TemporaryDirectory(dir=backup_dir(), prefix=".check-") as td:
            zf.extract(DB_NAME, td)
            con = sqlite3.connect(Path(td) / DB_NAME)
            try:
                result = con.execute("PRAGMA integrity_check").fetchone()[0]
            except sqlite3.DatabaseError as exc:
                result = str(exc)
            finally:
                con.close()
            if result != "ok":
                raise BackupError(f"SQLite integrity check failed: {result}")
    return manifest


def verify_and_record(name: str) -> tuple[bool, str]:
    path = backup_path(name)
    try:
        verify(path)
    except BackupError as exc:
        _record_check(name, False, str(exc))
        return False, str(exc)
    _record_check(name, True)
    return True, ""


def list_backups() -> list[dict]:
    """Every zip in the backups folder, newest first, with what its manifest says."""
    folder = backup_dir()
    state = _load_state()
    rows = []
    for path in folder.glob("*.zip"):
        if not path.is_file() or path.name.startswith("."):
            continue
        row = {"name": path.name, "size": path.stat().st_size, "mtime": path.stat().st_mtime,
               "manifest": None, "error": "", "check": state.get(path.name),
               "uploaded": (state.get(path.name) or {}).get("uploaded"),
               "original_name": (state.get(path.name) or {}).get("original_name", "")}
        try:
            row["uploaded_at"] = datetime.fromisoformat(row["uploaded"]) if row["uploaded"] else None
        except ValueError:
            row["uploaded_at"] = None
        try:
            with zipfile.ZipFile(path) as zf:
                row["manifest"] = read_manifest(zf)
        except (BackupError, zipfile.BadZipFile, OSError) as exc:
            row["error"] = str(exc) if isinstance(exc, BackupError) else "Not a readable zip"
        if row["manifest"]:
            try:
                row["created"] = datetime.fromisoformat(row["manifest"]["created"])
            except (KeyError, ValueError):
                row["created"] = datetime.fromtimestamp(row["mtime"])
        else:
            row["created"] = datetime.fromtimestamp(row["mtime"])
        rows.append(row)
    rows.sort(key=lambda r: r["created"], reverse=True)
    return rows


def last_backup() -> dict | None:
    """The newest readable backup you made (not one made automatically before a restore)."""
    return next((r for r in list_backups()
                 if r["manifest"] and r["manifest"].get("kind") == "manual" and not r["uploaded"]), None)


# A backup older than this many days (or none at all) counts as overdue: the Settings page
# shows a warning and the top-bar settings cog carries a dot until a fresh backup is made.
STALE_DAYS = 30


def staleness(session: Session) -> dict | None:
    """Whether backups are overdue, for the Settings alert and the top-bar cog dot.
    Returns None when there's nothing to warn about: no engagements yet, or a recent backup."""
    has_engagements = session.exec(select(func.count()).select_from(Engagement)).one() > 0
    if not has_engagements:
        return None
    latest = last_backup()
    if latest is None:
        return {"never": True, "days": None, "created": None, "contents": ""}
    created = latest["created"]
    days = (datetime.now() - created).days
    if days < STALE_DAYS:
        return None
    return {"never": False, "created": created, "days": days,
            "contents": latest["manifest"].get("contents", "")}


# --- restoring ------------------------------------------------------------------------

@dataclass
class EvidencePlan:
    """Where one engagement's evidence goes on a restore."""
    engagement_id: int
    engagement_name: str
    original_root: str
    target_root: str
    fallback: bool = False
    reason: str = ""
    files_to_add: int = 0
    files_present: int = 0
    bytes_to_add: int = 0
    conflicts: list[str] = field(default_factory=list)


@dataclass
class RestorePlan:
    name: str
    manifest: dict
    now: dict
    backup: dict
    evidence: list[EvidencePlan]
    conflicts: list[str]
    stamp: str
    created: datetime | None = None
    # job id -> (member prefix in the zip, target folder)
    jobs: dict[int, tuple[str, Path]] = field(default_factory=dict)
    space: list[str] = field(default_factory=list)   # disks without room for the evidence


def _root_usable(root: Path) -> tuple[bool, str]:
    """Can evidence go back to this engagement root? Yes if it's in RunBook's results folder (it can be
    created), or it already exists and is writable. A path elsewhere that doesn't exist is often an
    unmounted drive, and making it would write onto the mount point, so it isn't used."""
    try:
        root.resolve().relative_to(settings.results_dir.resolve())
        return True, ""
    except ValueError:
        pass
    if root.is_dir():
        if os.access(root, os.W_OK | os.X_OK):
            return True, ""
        return False, "isn't writable"
    return False, "isn't available"


def plan_restore(name: str) -> RestorePlan:
    """Check a backup and work out exactly what a restore would do, without changing anything."""
    path = backup_path(name)
    manifest = verify(path)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    with zipfile.ZipFile(path) as zf, tempfile.TemporaryDirectory(dir=backup_dir(), prefix=".plan-") as td:
        zf.extract(DB_NAME, td)
        con = sqlite3.connect(Path(td) / DB_NAME)
        try:
            names = dict(con.execute("SELECT id, name FROM engagement").fetchall())
        finally:
            con.close()
        members_by_job: dict[int, list[str]] = {}
        for member in manifest["files"]:
            if member.startswith("evidence/"):
                job_id = int(member.split("/", 2)[1])
                members_by_job.setdefault(job_id, []).append(member)

        by_root: dict[tuple[int, str], EvidencePlan] = {}
        jobs: dict[int, tuple[str, Path]] = {}
        for job_key, info in manifest.get("evidence", {}).items():
            job_id = int(job_key)
            folder = Path(info["folder"])
            root = folder.parent.parent
            eid = int(info.get("engagement_id") or 0)
            key = (eid, str(root))
            plan = by_root.get(key)
            if plan is None:
                usable, reason = _root_usable(root)
                target_root = root if usable else settings.results_dir / f"restored-{stamp}" / root.name
                plan = by_root[key] = EvidencePlan(eid, names.get(eid, f"Engagement #{eid}"), str(root),
                                                   str(target_root), fallback=not usable, reason=reason)
            target_folder = Path(plan.target_root) / folder.parent.name / folder.name
            jobs[job_id] = (f"evidence/{job_id}/", target_folder)
            for member in members_by_job.get(job_id, []):
                rel = _safe_relative(member[len(f"evidence/{job_id}/"):])
                target = target_folder.joinpath(*rel.parts)
                if target.is_symlink() or (target.exists() and not target.is_file()):
                    plan.conflicts.append(str(target))
                elif target.exists():
                    if _sha256_file(target) == manifest["files"][member]:
                        plan.files_present += 1
                    else:
                        plan.conflicts.append(str(target))
                else:
                    plan.files_to_add += 1
                    plan.bytes_to_add += zf.getinfo(member).file_size

    from app.db import session_scope  # here, so this module can be imported without the engine
    with session_scope() as session:
        now = live_counts(session)
    evidence = sorted(by_root.values(), key=lambda p: (p.engagement_name.lower(), p.original_root))
    conflicts = [c for p in evidence for c in p.conflicts]
    space: list[str] = []
    needed: dict[int, list] = {}   # per disk: bytes needed, free, a folder on it
    for p in evidence:
        anchor = Path(p.target_root)
        while not anchor.exists():
            anchor = anchor.parent
        dev = anchor.stat().st_dev
        entry = needed.setdefault(dev, [0, shutil.disk_usage(anchor).free, str(anchor)])
        entry[0] += p.bytes_to_add
    for total, free, where in needed.values():
        if total > free - UPLOAD_RESERVE:
            space.append(f"Not enough free space for the evidence on the disk holding {where}: "
                         f"{total} bytes needed, {free} free")
    try:
        created = datetime.fromisoformat(manifest.get("created", ""))
    except ValueError:
        created = None
    return RestorePlan(name, manifest, now, manifest.get("counts", {}), evidence, conflicts, stamp, created, jobs,
                       space)


def restore(name: str, runner) -> dict:
    """Restore a backup. The caller checks the confirmation; this checks everything else.
    Returns a summary for the activity log and the page."""
    from app.db import engine, init_db, log_activity, session_scope

    runner.pause()
    try:
        with session_scope() as session:
            active = session.exec(select(Job).where(Job.status.in_(("queued", "running")))).first()
        if active or runner.current_job is not None:
            raise BackupError("A job is queued or running. Stop it (or use Stop everything) before restoring.")
        plan = plan_restore(name)
        if plan.conflicts:
            raise BackupError(f"{len(plan.conflicts)} evidence file(s) already exist with different content, "
                              "so nothing was restored: " + ", ".join(plan.conflicts[:5]))
        if plan.space:
            raise BackupError("Nothing was restored. " + " ".join(plan.space))

        safety = create_backup("pre_restore", include_evidence=False, include_auth=False)
        path = backup_path(name)
        added = 0
        with zipfile.ZipFile(path) as zf, tempfile.TemporaryDirectory(dir=backup_dir(), prefix=".restore-") as td:
            zf.extract(DB_NAME, td)
            new_db = Path(td) / DB_NAME
            con = sqlite3.connect(new_db)
            try:
                # Point jobs whose evidence went somewhere new at it, and the engagement at its new folder.
                for job_id, (_prefix, target_folder) in plan.jobs.items():
                    con.execute("UPDATE job SET folder = ? WHERE id = ?", (str(target_folder), job_id))
                for ev in plan.evidence:
                    if ev.fallback:
                        con.execute("UPDATE engagement SET results_dir = ? WHERE id = ?",
                                    (ev.target_root, ev.engagement_id))
                # A job's folder is where RunBook reads and serves its evidence from. Anything that isn't a
                # RunBook job folder (an edited or uploaded backup could name any folder) is cleared.
                for job_id, folder in con.execute("SELECT id, folder FROM job WHERE folder != ''").fetchall():
                    path = Path(folder)
                    if not path.is_absolute() or ".." in path.parts or not JOB_FOLDER_RE.fullmatch(path.name):
                        con.execute("UPDATE job SET folder = '' WHERE id = ?", (job_id,))
                # A backup made while jobs were queued or running: those jobs can't carry on.
                when = datetime.now().isoformat(sep=" ", timespec="microseconds")
                con.execute("UPDATE job SET status = 'failed', finished_at = ?, error = "
                            "'Interrupted: restored from a backup made while this job was running' "
                            "WHERE status = 'running'", (when,))
                con.execute("UPDATE job SET status = 'stopped', finished_at = ?, summary = "
                            "'Removed from the queue: restored from a backup made while it was queued' "
                            "WHERE status = 'queued'", (when,))
                con.commit()
            finally:
                con.close()

            # Evidence first, while the current database is still in place: if this fails, nothing
            # in RunBook has changed, and only files that weren't there before have been added.
            for job_id, (prefix, target_folder) in plan.jobs.items():
                for member in plan.manifest["files"]:
                    if not member.startswith(prefix):
                        continue
                    rel = _safe_relative(member[len(prefix):])
                    target = target_folder.joinpath(*rel.parts)
                    if target.exists():
                        continue   # identical: checked by plan_restore
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(member) as src, target.open("xb") as dst:
                        shutil.copyfileobj(src, dst, 1 << 20)
                    added += 1

            # Replace the live database's contents in place, under SQLite's own locking.
            engine.dispose()
            src = sqlite3.connect(new_db)
            try:
                dst = sqlite3.connect(settings.database, timeout=30)
                try:
                    src.backup(dst)
                finally:
                    dst.close()
            finally:
                src.close()
        engine.dispose()
        init_db()   # a backup from an older RunBook gets any newer columns and migrations

        moved = [ev for ev in plan.evidence if ev.fallback]
        created = plan.manifest.get("created", "")
        detail = (f"{name} (made {created.replace('T', ' ')[:19]}): {plan.backup.get('engagements', 0)} engagement(s), "
                  f"{plan.backup.get('jobs', 0)} job(s), {plan.backup.get('findings', 0)} finding(s); "
                  f"{added} evidence file(s) added. The state before was saved as {safety.name}.")
        if moved:
            detail += " Evidence restored under results/ because the original folder wasn't available: " + \
                      "; ".join(f"{ev.engagement_name} → {ev.target_root}" for ev in moved)
        with session_scope() as session:
            log_activity(session, None, "backup restored", detail)
        runner.forget_all()
        return {"added": added, "safety": safety.name, "moved": moved, "detail": detail}
    finally:
        runner.resume()


def delete(name: str) -> None:
    path = backup_path(name)
    path.unlink()
    state = _load_state()
    if state.pop(name, None) is not None:
        _save_state(state)
