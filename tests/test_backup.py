"""Backups: creating, checking and restoring them, through the web app and the engine."""
import hashlib
import json
import shutil
import sqlite3
import stat
import zipfile
from datetime import date, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlmodel import select

from app import backup
from app.config import settings
from app.db import session_scope
from app.jobs import runner
from app.main import app
from app.models import Activity, AuthProfile, Engagement, Job
from conftest import TMP

TODAY = date.today()


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def clean_backups():
    shutil.rmtree(settings.backup_dir, ignore_errors=True)
    yield
    shutil.rmtree(settings.backup_dir, ignore_errors=True)


def add_engagement(name, results_dir=""):
    with session_scope() as session:
        e = Engagement(name=name, start_date=TODAY - timedelta(days=1), end_date=TODAY + timedelta(days=3),
                       results_dir=results_dir)
        session.add(e)
        session.commit()
        session.refresh(e)
        return e.id


def add_job(engagement_id, root: Path, files: dict[str, str], status="finished"):
    """A finished job with an evidence folder laid out as the runner makes it: <root>/<module>/<time>_job<id>."""
    with session_scope() as session:
        job = Job(engagement_id=engagement_id, module="nmap", target="203.0.113.10", status=status)
        session.add(job)
        session.commit()
        session.refresh(job)
        folder = root / "nmap" / f"2026-12-20_101500_job{job.id}"
        folder.mkdir(parents=True)
        for rel, content in files.items():
            (folder / rel).parent.mkdir(parents=True, exist_ok=True)
            (folder / rel).write_text(content)
        job.folder = str(folder)
        session.add(job)
        session.commit()
        return job.id, folder


def engagement_exists(engagement_id):
    with session_scope() as session:
        return session.get(Engagement, engagement_id) is not None


def job_folder(job_id):
    with session_scope() as session:
        return Path(session.get(Job, job_id).folder)


def make(client, contents="full", include_auth=False):
    data = {"contents": contents}
    if include_auth:
        data["include_auth"] = "1"
    res = client.post("/backups", data=data, follow_redirects=False)
    assert res.status_code == 303, res.text
    assert "created=" in res.headers["location"], res.headers["location"]
    return res.headers["location"].split("created=", 1)[1]


def restore(client, name, confirm="restore"):
    return client.post(f"/backups/{name}/restore", data={"confirm": confirm}, follow_redirects=False)


# --- the pages -----------------------------------------------------------------------

def test_settings_links_to_backups_and_warns_when_overdue(client):
    add_engagement("Landing check")
    settings = client.get("/settings").text
    assert 'href="/backups"' in settings and "Manage backups" in settings
    assert "No backup yet." in settings                     # an engagement exists but nothing is backed up
    assert "cog-dot" in client.get("/").text                # the overdue dot shows app-wide, incl. the homepage
    make(client, "database")
    settings = client.get("/settings").text
    assert "No backup yet." not in settings                 # a fresh backup clears the warning
    assert "No backup in the last 30 days" not in settings
    assert "cog-dot" not in client.get("/").text            # and clears the cog dot


def test_backups_page_lists_a_backup_with_its_counts(client):
    name = make(client)
    page = client.get("/backups").text
    assert name in page
    assert "✓ Verified" in page
    assert "Database and evidence · auth values left out" in page


# --- what's in a backup ------------------------------------------------------------------

def test_full_backup_holds_database_evidence_and_hashes(client):
    eid = add_engagement("Zip contents")
    job_id, folder = add_job(eid, settings.results_dir / f"zip-contents-{eid}",
                             {"nmap.xml": "<nmaprun/>", "output/screenshot/a.png": "png"})
    (folder / "link").symlink_to("/etc/passwd")
    name = make(client)
    path = settings.backup_dir / name
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(settings.backup_dir.stat().st_mode) == 0o700
    with zipfile.ZipFile(path) as zf:
        manifest = json.loads(zf.read("manifest.json"))
        assert f"evidence/{job_id}/nmap.xml" in zf.namelist()
        assert f"evidence/{job_id}/output/screenshot/a.png" in zf.namelist()
        assert f"evidence/{job_id}/link" not in zf.namelist()   # links are never followed
        assert manifest["evidence"][str(job_id)]["folder"] == str(folder)
        assert manifest["files"][f"evidence/{job_id}/nmap.xml"] == hashlib.sha256(b"<nmaprun/>").hexdigest()
        sums = zf.read("SHA256SUMS").decode()
        assert f"{manifest['db_sha256']}  runbook.db" in sums
        assert manifest["contents"] == "full"
    assert not list(settings.backup_dir.glob(".*partial"))


def test_database_only_backup_has_no_evidence(client):
    eid = add_engagement("DB only")
    add_job(eid, settings.results_dir / f"db-only-{eid}", {"nmap.xml": "x"})
    name = make(client, "database")
    with zipfile.ZipFile(settings.backup_dir / name) as zf:
        assert not [n for n in zf.namelist() if n.startswith("evidence/")]
        assert json.loads(zf.read("manifest.json"))["contents"] == "database"


def _auth_in_backup(name):
    with zipfile.ZipFile(settings.backup_dir / name) as zf:
        zf.extract("runbook.db", TMP / "auth-check")
    con = sqlite3.connect(TMP / "auth-check" / "runbook.db")
    try:
        return con.execute("SELECT headers, cleared, status FROM authprofile WHERE name = 'Backup admin'").fetchone()
    finally:
        con.close()
        shutil.rmtree(TMP / "auth-check")


def test_auth_values_are_left_out_unless_asked_for(client):
    eid = add_engagement("Auth values")
    with session_scope() as session:
        session.add(AuthProfile(engagement_id=eid, name="Backup admin", applies_to="https://a.example.test/",
                                headers="Cookie: session=SECRETVALUE", status="ok"))
        session.commit()
    headers, cleared, status = _auth_in_backup(make(client))
    assert (headers, cleared, status) == ("", 1, "cleared")
    headers, cleared, _ = _auth_in_backup(make(client, include_auth=True))
    assert "SECRETVALUE" in headers and cleared == 0
    with session_scope() as session:   # the live profile is untouched
        p = session.exec(select(AuthProfile).where(AuthProfile.name == "Backup admin")).one()
        assert "SECRETVALUE" in p.headers


def test_backup_records_running_jobs(client):
    eid = add_engagement("Busy")
    job_id, _ = add_job(eid, settings.results_dir / f"busy-{eid}", {"stdout.log": "x"}, status="running")
    try:
        assert "may be incomplete" in client.get("/backups").text
        name = make(client, "database")
        with zipfile.ZipFile(settings.backup_dir / name) as zf:
            assert any(f"#{job_id}" in a for a in json.loads(zf.read("manifest.json"))["active_jobs"])
    finally:
        with session_scope() as session:
            job = session.get(Job, job_id)
            job.status = "failed"
            session.add(job)
            session.commit()


def test_old_backups_are_pruned(client, monkeypatch):
    monkeypatch.setattr(settings, "backup_keep", 2)
    names = [make(client, "database") for _ in range(3)]
    left = sorted(p.name for p in settings.backup_dir.glob("*.zip"))
    assert left == sorted(names[1:])


# --- checking -----------------------------------------------------------------------------

def _rewrite(name, change):
    """Rewrite a backup zip, letting change(member name, data) alter or drop members."""
    src = settings.backup_dir / name
    tmp = src.with_suffix(".tmp")
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(tmp, "w") as zout:
        for item in zin.infolist():
            result = change(item.filename, zin.read(item.filename))
            if result is not None:
                zout.writestr(item.filename, result)
    tmp.replace(src)


def test_tampered_evidence_fails_the_check(client):
    eid = add_engagement("Tamper")
    job_id, _ = add_job(eid, settings.results_dir / f"tamper-{eid}", {"nmap.xml": "original"})
    name = make(client)
    _rewrite(name, lambda n, d: b"changed" if n == f"evidence/{job_id}/nmap.xml" else d)
    res = client.post(f"/backups/{name}/verify", follow_redirects=True)
    assert "Check failed" in res.text and "SHA-256 doesn" in res.text
    page = client.get(f"/backups/{name}/restore").text
    assert "Can't restore" in page


def test_unsafe_paths_are_refused(client):
    name = make(client, "database")

    def add_traversal(n, d):
        if n == "manifest.json":
            m = json.loads(d)
            m["files"]["evidence/1/../../../escape"] = hashlib.sha256(b"x").hexdigest()
            return json.dumps(m).encode()
        return d
    _rewrite(name, add_traversal)
    with zipfile.ZipFile(settings.backup_dir / name, "a") as zf:
        zf.writestr("evidence/1/../../../escape", b"x")
    with pytest.raises(backup.BackupError, match="Unsafe path"):
        backup.verify(settings.backup_dir / name)


def test_unreadable_zip_is_listed_not_an_error(client):
    backup.backup_dir()
    (settings.backup_dir / "notes.zip").write_bytes(b"not a zip")
    page = client.get("/backups").text
    assert "notes.zip" in page and "Unreadable" in page


def test_backup_names_are_checked(client):
    assert client.get("/backups/..%2F..%2Fetc%2Fpasswd/download").status_code == 404
    assert client.get("/backups/missing.zip/download").status_code == 404


def test_download(client):
    name = make(client, "database")
    res = client.get(f"/backups/{name}/download")
    assert res.status_code == 200 and res.content[:2] == b"PK"


def test_delete(client):
    name = make(client, "database")
    client.post(f"/backups/{name}/delete")
    assert not (settings.backup_dir / name).exists()
    with session_scope() as session:
        assert session.exec(select(Activity).where(Activity.action == "backup deleted",
                                                   Activity.detail == name)).first()


# --- restoring -----------------------------------------------------------------------------

def test_restore_needs_confirmation(client):
    eid = add_engagement("Unconfirmed")
    name = make(client, "database")
    later = add_engagement("Made after")
    res = restore(client, name, confirm="yes")
    assert "confirm_error=1" in res.headers["location"]
    assert engagement_exists(later)


def test_restore_round_trip(client):
    eid = add_engagement("Round trip")
    job_id, folder = add_job(eid, settings.results_dir / f"round-trip-{eid}", {"nmap.xml": "<nmaprun/>"})
    name = make(client)
    later = add_engagement("Made after the backup")
    (folder / "nmap.xml").unlink()

    page = client.get(f"/backups/{name}/restore").text
    assert "Restore the backup from" in page
    assert "1 file to add" in page

    res = restore(client, name)
    assert "restored=" in res.headers["location"], res.headers["location"]
    assert not engagement_exists(later)
    assert engagement_exists(eid)
    assert (folder / "nmap.xml").read_text() == "<nmaprun/>"
    assert job_folder(job_id) == folder
    assert list(settings.backup_dir.glob("runbook-before-restore_*.zip"))
    with session_scope() as session:
        assert session.exec(select(Activity).where(Activity.action == "backup restored")).first()
    assert not runner.paused
    assert "Restored" in client.get(res.headers["location"]).text
    # The before-restore backup doesn't count as "your last backup" in Settings.
    (settings.backup_dir / name).unlink()
    assert "No backup yet." in client.get("/settings").text


def test_before_restore_backup_undoes_a_restore(client):
    name = make(client, "database")
    later = add_engagement("Kept by the undo")
    assert restore(client, name).status_code == 303
    assert not engagement_exists(later)
    undo = next(settings.backup_dir.glob("runbook-before-restore_*.zip")).name
    assert "restored=" in restore(client, undo).headers["location"]
    assert engagement_exists(later)


def test_evidence_goes_under_results_when_its_folder_is_gone(client):
    usb = TMP / "usb" / "globex"
    eid = add_engagement("Unmounted drive", results_dir=str(usb))
    job_id, folder = add_job(eid, usb, {"nmap.xml": "<usb/>"})
    name = make(client)
    shutil.rmtree(TMP / "usb")   # the drive isn't mounted any more

    page = client.get(f"/backups/{name}/restore").text
    assert "isn&#39;t available, so restored under results/" in page

    assert "restored=" in restore(client, name).headers["location"]
    assert not (TMP / "usb").exists()   # never recreated on the mount point
    new_folder = job_folder(job_id)
    assert new_folder.is_relative_to(settings.results_dir)
    assert new_folder.parent.parent.parent.name.startswith("restored-")
    assert (new_folder / "nmap.xml").read_text() == "<usb/>"
    with session_scope() as session:
        assert Path(session.get(Engagement, eid).results_dir) == new_folder.parent.parent
    assert client.get(f"/jobs/{job_id}/files/nmap.xml").text == "<usb/>"


def test_restore_never_overwrites_evidence(client):
    eid = add_engagement("Changed evidence")
    _, folder = add_job(eid, settings.results_dir / f"changed-{eid}", {"nmap.xml": "original"})
    name = make(client)
    later = add_engagement("Still here")
    (folder / "nmap.xml").write_text("edited since")

    assert "already exist with different content" in client.get(f"/backups/{name}/restore").text
    res = restore(client, name)
    assert "error=" in res.headers["location"]
    assert engagement_exists(later)
    assert (folder / "nmap.xml").read_text() == "edited since"
    assert not list(settings.backup_dir.glob("runbook-before-restore_*.zip"))


def test_restore_refused_while_a_job_is_queued(client):
    eid = add_engagement("Queue busy")
    name = make(client, "database")
    job_id, _ = add_job(eid, settings.results_dir / f"queue-busy-{eid}", {}, status="queued")
    try:
        assert "queued or running" in client.get(f"/backups/{name}/restore").text
        res = restore(client, name)
        assert "error=" in res.headers["location"]
        assert engagement_exists(eid)
        assert not runner.paused
    finally:
        with session_scope() as session:
            job = session.get(Job, job_id)
            job.status = "stopped"
            session.add(job)
            session.commit()


def test_jobs_active_in_the_backup_are_not_left_active(client):
    eid = add_engagement("Active in backup")
    job_id, _ = add_job(eid, settings.results_dir / f"active-{eid}", {"stdout.log": "x"}, status="running")
    name = make(client)
    with session_scope() as session:
        job = session.get(Job, job_id)
        job.status = "finished"
        session.add(job)
        session.commit()
    assert "restored=" in restore(client, name).headers["location"]
    with session_scope() as session:
        job = session.get(Job, job_id)
        assert job.status == "failed" and "restored from a backup" in job.error


def test_runs_are_refused_while_the_queue_is_paused(client):
    eid = add_engagement("Paused")
    runner.pause()
    try:
        res = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "203.0.113.10"})
        assert res.status_code == 409 and "being restored" in res.json()["error"]
    finally:
        runner.resume()


# --- uploading ---------------------------------------------------------------------------------

def upload(client, data: bytes, filename="backup.zip", headers=None):
    return client.post(f"/backups/upload?filename={filename}", content=data,
                       headers={"Content-Type": "application/zip", **(headers or {})})


def test_upload_keeps_a_checked_backup_without_restoring_it(client):
    name = make(client, "database")
    data = (settings.backup_dir / name).read_bytes()
    (settings.backup_dir / name).unlink()
    later = add_engagement("Not touched by an upload")
    res = upload(client, data, filename="from-laptop.zip")
    assert res.status_code == 200, res.text
    kept = res.json()["name"]
    assert kept.startswith("runbook-uploaded_")
    assert (settings.backup_dir / kept).read_bytes() == data
    assert stat.S_IMODE((settings.backup_dir / kept).stat().st_mode) == 0o600
    assert engagement_exists(later)   # uploading never restores
    page = client.get(res.json()["redirect"]).text
    assert "Uploaded and checked" in page and "from from-laptop.zip" in page and "✓ Verified" in page
    assert "No backup yet." in client.get("/settings").text   # an upload isn't a backup made here
    with session_scope() as session:
        assert session.exec(select(Activity).where(Activity.action == "backup uploaded")).first()
    assert "restored=" in restore(client, kept).headers["location"]
    assert not engagement_exists(later)


def test_upload_that_isnt_a_backup_is_not_kept(client):
    res = upload(client, b"PK not really a zip")
    assert res.status_code == 400 and "Not kept" in res.json()["error"]
    assert not list(settings.backup_dir.glob("*.zip"))
    assert not list(settings.backup_dir.glob(".upload-*"))


def test_tampered_upload_is_not_kept(client):
    eid = add_engagement("Tampered upload")
    job_id, _ = add_job(eid, settings.results_dir / f"tampered-upload-{eid}", {"nmap.xml": "original"})
    name = make(client)
    _rewrite(name, lambda n, d: b"changed" if n == f"evidence/{job_id}/nmap.xml" else d)
    data = (settings.backup_dir / name).read_bytes()
    (settings.backup_dir / name).unlink()
    res = upload(client, data)
    assert res.status_code == 400 and "SHA-256" in res.json()["error"]
    assert not list(settings.backup_dir.glob("*.zip"))


def test_upload_refused_without_room(client, monkeypatch):
    monkeypatch.setattr(backup, "free_space", lambda path=None: 10 * 1024 * 1024)
    res = upload(client, b"x" * 100)
    assert res.status_code == 413 and "Not enough free space" in res.json()["error"]


def test_duplicate_names_in_the_zip_are_refused(client):
    name = make(client, "database")
    with zipfile.ZipFile(settings.backup_dir / name, "a") as zf:
        with pytest.warns(UserWarning):
            zf.writestr("runbook.db", b"another database")
    with pytest.raises(backup.BackupError, match="same name"):
        backup.verify(settings.backup_dir / name)


@pytest.mark.parametrize("headers", [{"Origin": "https://evil.example"}, {"Origin": "null"},
                                     {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}])
def test_backup_actions_refuse_other_sites(client, headers):
    name = make(client, "database")
    later = add_engagement("Cross-site check")
    assert upload(client, (settings.backup_dir / name).read_bytes(), headers=headers).status_code == 403
    assert client.post("/backups", data={"contents": "database"}, headers=headers).status_code == 403
    assert client.post(f"/backups/{name}/restore", data={"confirm": "restore"}, headers=headers).status_code == 403
    assert client.post(f"/backups/{name}/delete", headers=headers).status_code == 403
    assert engagement_exists(later)
    assert (settings.backup_dir / name).exists()


def test_backup_actions_accept_runbooks_own_pages(client):
    headers = {"Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"}
    res = client.post("/backups", data={"contents": "database"}, headers=headers, follow_redirects=False)
    assert res.status_code == 303 and "created=" in res.headers["location"]


def test_restore_clears_job_folders_that_arent_runbook_job_folders(client):
    eid = add_engagement("Crafted folder")
    with session_scope() as session:
        job = Job(engagement_id=eid, module="nmap", target="203.0.113.10", status="finished", folder=str(TMP))
        session.add(job)
        session.commit()
        job_id = job.id
    (TMP / "secret.txt").write_text("not evidence")
    name = make(client, "database")
    assert client.get(f"/jobs/{job_id}/files/secret.txt").status_code == 200   # before: served from any folder
    assert "restored=" in restore(client, name).headers["location"]
    assert job_folder(job_id) == Path("")
    assert client.get(f"/jobs/{job_id}/files/secret.txt").status_code == 404


def test_restore_refused_without_room_for_the_evidence(client, monkeypatch):
    eid = add_engagement("No room")
    _, folder = add_job(eid, settings.results_dir / f"no-room-{eid}", {"nmap.xml": "x" * 1000})
    name = make(client)
    later = add_engagement("Kept: no room")
    (folder / "nmap.xml").unlink()
    real = shutil.disk_usage
    monkeypatch.setattr(backup.shutil, "disk_usage",
                        lambda p: real(p)._replace(free=backup.UPLOAD_RESERVE + 10))
    assert "Not enough free space for the evidence" in client.get(f"/backups/{name}/restore").text
    assert "error=" in restore(client, name).headers["location"]
    assert engagement_exists(later)
