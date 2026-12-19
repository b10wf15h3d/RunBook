"""Evidence export (zip with a SHA-256 manifest, CSV, JSON, Markdown) and browser notifications."""
import csv
import hashlib
import io
import json
import os
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlmodel import select

from app.db import session_scope
from app.main import app
from app.models import Finding, Job
from test_app import make_engagement, wait_for


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def engagement(client):
    """Two real jobs (Nuclei and testssl.sh) on one target, so their findings merge and have evidence."""
    eid = make_engagement(client, name="Export test", prod="", nonprod="portal.example.test")
    for module_id in ("nuclei", "testssl"):
        job = client.post(f"/engagements/{eid}/modules/{module_id}/run",
                          data={"target": "https://portal.example.test"}).json()["job_id"]
        assert wait_for(client, job) == "finished"
    with session_scope() as session:   # tool output that a spreadsheet would treat as a formula
        job_id = session.exec(select(Job.id).where(Job.engagement_id == eid)).first()
        session.add(Finding(engagement_id=eid, job_id=job_id, module="nuclei", title="=HYPERLINK(\"http://x\")",
                            target="https://portal.example.test", detail="has ``` backticks", severity="low"))
        session.commit()
    return eid


def read_zip(res) -> zipfile.ZipFile:
    assert res.status_code == 200, res.text
    return zipfile.ZipFile(io.BytesIO(res.content))


def test_zip_has_everything_and_a_valid_manifest(client, engagement):
    res = client.get(f"/engagements/{engagement}/export.zip")
    assert res.headers["content-type"] == "application/zip"
    assert "export-test-" in res.headers["content-disposition"]
    zf = read_zip(res)
    names = zf.namelist()
    for name in ("README.txt", "engagement.json", "findings/issues.csv", "findings/findings.csv",
                 "findings/findings.json", "findings/findings.md", "jobs.csv", "activity.csv", "SHA256SUMS"):
        assert name in names, name
    assert any(n.startswith("evidence/nuclei/") and n.endswith("/nuclei.jsonl") for n in names)
    assert any(n.startswith("evidence/testssl/") and n.endswith("/command.txt") for n in names)
    # Every file is in the manifest with its correct SHA-256, in sha256sum's format
    manifest = zf.read("SHA256SUMS").decode()
    listed = {}
    for line in manifest.splitlines():
        digest, name = line.split("  ", 1)
        listed[name] = digest
    assert set(listed) == set(names) - {"SHA256SUMS"}
    for name, digest in listed.items():
        assert hashlib.sha256(zf.read(name)).hexdigest() == digest, name
    # The manifest's own hash is returned and logged in the activity log
    manifest_hash = hashlib.sha256(manifest.encode()).hexdigest()
    assert res.headers["x-runbook-manifest-sha256"] == manifest_hash
    log = client.get(f"/engagements/{engagement}/activity").text
    assert "evidence exported" in log and manifest_hash in log
    scope = json.loads(zf.read("engagement.json"))["scope"]
    assert scope == [{"value": "portal.example.test", "production": False}]


def test_zip_without_evidence(client, engagement):
    zf = read_zip(client.get(f"/engagements/{engagement}/export.zip", params={"evidence": "0"}))
    assert not any(n.startswith("evidence/") for n in zf.namelist())
    assert "Raw evidence files were left out" in zf.read("README.txt").decode()


def test_zip_never_follows_links_out_of_a_job_folder(client, engagement, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("not evidence")
    with session_scope() as session:
        folder = Path(session.exec(select(Job.folder).where(Job.engagement_id == engagement)).first())
    link = folder / "link.txt"
    link.symlink_to(secret)
    try:
        zf = read_zip(client.get(f"/engagements/{engagement}/export.zip"))
        assert not any(n.endswith("/link.txt") for n in zf.namelist())
        assert "link.txt" in zf.read("evidence/SKIPPED.txt").decode()
        assert b"not evidence" not in b"".join(zf.read(n) for n in zf.namelist())
    finally:
        link.unlink()


def test_csv_exports(client, engagement):
    rows = list(csv.DictReader(io.StringIO(client.get(f"/engagements/{engagement}/findings.csv").text)))
    with session_scope() as session:
        total = len(list(session.exec(select(Finding.id).where(Finding.engagement_id == engagement))))
    assert len(rows) == total
    hsts = [r for r in rows if r["issue_title"] == "Missing security header: Strict-Transport-Security"]
    assert {r["tool"] for r in hsts} == {"Nuclei", "testssl.sh"} and len({r["issue_id"] for r in hsts}) == 1
    assert all(r["evidence_path"].startswith(("evidence/nuclei/", "evidence/testssl/")) for r in hsts)
    formula = next(r for r in rows if "HYPERLINK" in r["title"])
    assert formula["title"].startswith("'=")           # not run as a formula by a spreadsheet
    issues = list(csv.DictReader(io.StringIO(client.get(f"/engagements/{engagement}/issues.csv").text)))
    assert len(issues) < len(rows)
    merged = next(i for i in issues if i["title"] == "Missing security header: Strict-Transport-Security")
    assert merged["tools"] == "Nuclei, testssl.sh" and len(merged["finding_ids"].split(", ")) == 2


def test_json_and_markdown_exports(client, engagement):
    data = client.get(f"/engagements/{engagement}/findings.json").json()
    assert data["engagement"]["name"] == "Export test"
    severities = [i["severity"] for i in data["issues"]]
    order = ["critical", "high", "medium", "low", "unrated", "info"]
    assert severities == sorted(severities, key=order.index)      # most severe first
    assert data["issues"][0]["title"].startswith("ROBOT")
    md = client.get(f"/engagements/{engagement}/findings.md").text
    assert md.startswith("# Findings: Export test")
    assert "ROBOT" in md and "Wappalyzer Technology Detection" not in md      # info left out by default
    assert "````\nhttps://portal.example.test\nhas ``` backticks\n````" in md  # fence can't be broken out of
    assert "Wappalyzer" in client.get(f"/engagements/{engagement}/findings.md", params={"info": "1"}).text


def test_findings_tab_links_to_exports(client, engagement):
    page = client.get(f"/engagements/{engagement}/findings").text
    for link in ("export.zip", "export.zip?evidence=0", "findings.csv", "issues.csv", "findings.json", "findings.md"):
        assert f'href="/engagements/{engagement}/{link}"' in page, link


# --- notifications -------------------------------------------------------------------

def test_notifications_feed(client, engagement):
    first = client.get("/notifications").json()
    assert first["events"] == [] and first["cursor"] > 0         # no history replayed
    job = client.post(f"/engagements/{engagement}/modules/testssl/run",
                      data={"target": "https://portal.example.test"}).json()["job_id"]
    assert wait_for(client, job) == "finished"
    feed = client.get("/notifications", params={"after": first["cursor"]}).json()
    event = next(e for e in feed["events"] if e["job_id"] == job)
    assert event["status"] == "finished" and event["tool"] == "testssl.sh"
    assert event["target"] == "https://portal.example.test" and event["engagement"] == "Export test"
    assert event["critical"] == 1                                 # ROBOT in the sample output
    assert feed["queue_empty"] is True and feed["cursor"] > first["cursor"]
    again = client.get("/notifications", params={"after": feed["cursor"]}).json()
    assert again["events"] == []


def test_notifications_include_refused_jobs(client, engagement):
    cursor = client.get("/notifications").json()["cursor"]
    os.environ["FAKE_DELAY"] = "0.4"
    try:
        first = client.post(f"/engagements/{engagement}/modules/nuclei/run",
                            data={"target": "https://portal.example.test"}).json()["job_id"]
        queued = client.post(f"/engagements/{engagement}/modules/testssl/run",
                             data={"target": "https://portal.example.test"}).json()["job_id"]
        with session_scope() as session:          # the scope changes while the second job waits
            from app.models import ScopeEntry
            for entry in session.exec(select(ScopeEntry).where(ScopeEntry.engagement_id == engagement)):
                entry.value = "other.example.test"
                session.add(entry)
            session.commit()
        wait_for(client, first)
        assert wait_for(client, queued) == "failed"
    finally:
        del os.environ["FAKE_DELAY"]
        with session_scope() as session:
            from app.models import ScopeEntry
            for entry in session.exec(select(ScopeEntry).where(ScopeEntry.engagement_id == engagement)):
                entry.value = "portal.example.test"
                session.add(entry)
            session.commit()
    events = client.get("/notifications", params={"after": cursor}).json()["events"]
    refused = next(e for e in events if e["job_id"] == queued)
    assert refused["status"] == "failed" and "Refused when the job was due to start" in refused["summary"]


def test_notification_menu_on_every_page(client, engagement):
    for path in ("/", f"/engagements/{engagement}", "/tools"):
        page = client.get(path).text
        assert 'id="notify-menu"' in page and '<script src="/static/notify.js?v=' in page
    assert client.get("/static/notify.js").status_code == 200


def test_static_files_are_versioned_so_updates_load(client):
    """Each CSS and JavaScript link carries a version from the file's content, so a browser never keeps
    using an old stylesheet after RunBook is updated (which leaves new pages unstyled)."""
    import hashlib
    import re
    from pathlib import Path
    page = client.get("/").text
    version = re.search(r'href="/static/style.css\?v=([0-9a-f]{10})"', page)[1]
    css = (Path(__file__).resolve().parents[1] / "app" / "static" / "style.css").read_bytes()
    assert version == hashlib.sha256(css).hexdigest()[:10]
    assert client.get(f"/static/style.css?v={version}").status_code == 200
