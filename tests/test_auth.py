"""Authentication profiles: headers and placeholders, redaction, the profile form, the panels' Authentication
dropdown (always None by default), session checks before, during and after jobs against a real local site
with a login session, Burp-kept sessions through a proxy, and clearing values when the engagement ends."""
import io
import json
import shutil
import threading
import zipfile
from datetime import date, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlmodel import select

import app.jobs as jobs
from app import auth
from app.db import session_scope
from app.jobs import auth_start_reason
from app.main import app
from app.models import Activity, AuthProfile, Engagement, Finding, Job
from app.registry import _modules, register
from modules.base import FindingData, Module, ParseResult, parse_timestamp
from modules.feroxbuster import module as ferox
from modules.katana import module as katana
from modules.wpscan import module as wpscan
from test_app import make_engagement, wait_for
from webcheck_site import Proxy, SessionSite, make_cert

TOKEN = "s3ss10n-T0KEN-value"
pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl for the test site's certificate")


class AuthProbe(Module):
    """A stand-in web tool (tests/fakebin/authprobe) that takes -H headers."""
    id = "authprobe"
    name = "AuthProbe"
    description = "Test tool"
    binary = "authprobe"
    target_type = "url"
    web_family = "headers"
    auth_header_flag = "-H"
    order = 999

    def build_command(self, target, opts, ctx):
        return ["authprobe", target]

    def parse(self, folder: Path, target: str) -> ParseResult:
        data = json.loads(self.read_text(folder, "authprobe.json"))
        return ParseResult("ok", f"account {data['account_status']}", [
            FindingData(f["title"], "info", target, f"seen at {f['at']}", "authprobe.json", parse_timestamp(f["at"]))
            for f in data["findings"]])


@pytest.fixture
def probe():
    register(AuthProbe())
    yield
    _modules.pop("authprobe", None)


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    return make_cert(tmp_path_factory.mktemp("cert"))


@pytest.fixture
def site(cert):
    s = SessionSite(cert, {TOKEN})
    yield s
    s.close()


def new_engagement(client, site, **extra):
    return make_engagement(client, name=extra.pop("name", "Auth test"), prod="",
                           nonprod=f"127.0.0.1\n{site.url}", **extra)


def add_profile(client, eid, site, **fields):
    data = {"name": "Admin user", "applies_to": site.url, "mode": "headers",
            "headers": f"Cookie: sid={TOKEN}; theme=dark\nX-CSRF-Token: csrf-abcdef123",
            "check_url": site.url + "/account", "check_kind": "contains", "check_text": "Sign out",
            "interval": "5", "on_expiry": "mark", "exclude_paths": "/logout\n/account/delete", "clear_on_end": "1"}
    data.update(fields)
    res = client.post(f"/engagements/{eid}/auth", data=data)
    assert res.status_code == 200, res.text
    return res.json()["id"]


# --- Headers, placeholders and redaction --------------------------------------------------------

def test_header_parsing_and_errors_never_show_values():
    assert auth.parse_headers("Cookie: a=b\n\nX-Api-Key:  k1 ") == [("Cookie", "a=b"), ("X-Api-Key", "k1")]
    for bad in ("no colon secretvalue", "Bad Name: x", "Cookie:", "Host: example.test"):
        with pytest.raises(ValueError) as exc:
            auth.parse_headers(bad)
        assert "secretvalue" not in str(exc.value)


def test_secrets_cover_whole_values_encoded_forms_and_cookie_pieces():
    p = AuthProfile(engagement_id=0, name="Admin user", applies_to="https://a.test",
                    headers=f"Cookie: sid={TOKEN}; theme=dark\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.x.y")
    pairs = dict(auth.secrets(p))
    assert pairs[TOKEN] == "«Admin user: Cookie»" and pairs["eyJhbGciOiJIUzI1NiJ9.x.y"] == "«Admin user: Authorization»"
    assert "dark" not in pairs       # too short to replace safely
    text = f"Cookie: sid={TOKEN}; theme=dark url=sid%3D{TOKEN}%3B%20theme%3Ddark token {TOKEN}"
    out = auth.redact(text, auth.secrets(p))
    assert TOKEN not in out and "«Admin user: Cookie»" in out
    assert auth.masked(p) == ["Cookie: sid=••••, theme=••••", "Authorization: ••••.x.y"]


def test_covers_same_site_and_path():
    assert auth.covers("https://a.test", "https://a.test/app")
    assert auth.covers("https://a.test/app", "https://a.test/app/x")
    assert not auth.covers("https://a.test/app", "https://a.test/")
    assert not auth.covers("https://a.test", "http://a.test") and not auth.covers("https://a.test", "https://b.test")


def test_modules_build_auth_and_exclude_arguments():
    headers = [("Cookie", "«P: Cookie»"), ("X-Api-Key", "«P: X-Api-Key»")]
    assert katana.auth_args(headers) == ["-H", "Cookie: «P: Cookie»", "-H", "X-Api-Key: «P: X-Api-Key»"]
    assert wpscan.auth_args(headers) == ["--headers", "Cookie: «P: Cookie»; X-Api-Key: «P: X-Api-Key»"]
    assert katana.exclude_args("https://a.test:8443/app", ["/logout"]) == [
        "-cos", r"^https://a\.test:8443/(logout)(/|\?|#|$)"]
    assert ferox.exclude_args("https://a.test", ["/logout", "/x/y"]) == [
        "--dont-scan", "https://a.test/logout", "--dont-scan", "https://a.test/x/y"]


# --- The profile form ---------------------------------------------------------------------------

def test_profile_form_validation(client, site):
    eid = new_engagement(client, site, name="Auth form")
    base = {"name": "Admin user", "applies_to": site.url, "mode": "headers", "headers": f"Cookie: sid={TOKEN}",
            "interval": "5", "on_expiry": "mark", "check_kind": "contains"}
    cases = [
        ({"name": "../bad"}, "Name:"),
        ({"applies_to": "https://elsewhere.test"}, "Applies to"),
        ({"headers": "not a header line"}, "Header line 1"),
        ({"headers": ""}, "Add at least one header"),
        ({"mode": "burp"}, "needs the engagement's proxy"),
        ({"check_url": "https://elsewhere.test/account"}, "must be"),
        ({"check_url": site.url + "/account", "check_text": ""}, "enter text the page contains"),
        ({"exclude_paths": "logout"}, "must be a path starting with /"),
        ({"interval": "7"}, "how often"),
    ]
    for change, message in cases:
        res = client.post(f"/engagements/{eid}/auth", data={**base, **change})
        assert res.status_code == 400 and message in res.json()["error"], (change, res.text)
        assert TOKEN not in res.text
    add_profile(client, eid, site)
    res = client.post(f"/engagements/{eid}/auth", data={**base, "name": "admin USER"})
    assert "already a profile called Admin user" in res.json()["error"]


def test_values_are_never_shown_or_logged(client, site):
    eid = new_engagement(client, site, name="Auth values")
    pid = add_profile(client, eid, site)
    page = client.get(f"/engagements/{eid}").text
    assert 'id="auth"' in page and "Admin user" in page and "Cookie: sid=••••, theme=••••" in page
    assert TOKEN not in page and "csrf-abcdef123" not in page
    # Saving with the headers left blank keeps the saved values.
    client.post(f"/engagements/{eid}/auth/{pid}", data={"name": "Admin user", "applies_to": site.url, "mode": "headers",
                                                         "headers": "", "interval": "0", "on_expiry": "stop",
                                                         "check_kind": "status"})
    with session_scope() as session:
        p = session.get(AuthProfile, pid)
        assert TOKEN in p.headers and p.interval == 0 and p.on_expiry == "stop"
        details = " ".join(a.detail for a in session.exec(select(Activity).where(Activity.engagement_id == eid)))
    assert "auth profile added" not in details and "Admin user for" in details   # the summary is logged
    assert TOKEN not in details and "csrf-abcdef123" not in details


# --- Panels and previews --------------------------------------------------------------------------

def test_every_auth_panel_starts_unauthenticated(client, site):
    eid = new_engagement(client, site, name="Auth panels")
    add_profile(client, eid, site)
    page = client.get(f"/engagements/{eid}").text
    from app.registry import all_modules
    for module in all_modules():
        start = page.find(f'data-module="{module.id}"')
        if start < 0:
            continue
        panel = page[start:page.find('class="card panel"', start + 10)]
        if module.supports_auth:
            assert '<select name="auth" class="auth">' in panel, module.id
            assert '<option value="" selected>None (unauthenticated)</option>' in panel, module.id
        else:
            assert 'name="auth"' not in panel, module.id
    assert "nmap" not in [m.id for m in all_modules() if m.supports_auth]


def test_preview_with_a_profile_shows_placeholders_only(client, site):
    eid = new_engagement(client, site, name="Auth preview")
    pid = add_profile(client, eid, site)
    url = f"/engagements/{eid}/modules/katana/preview"
    plain = client.get(url, params={"target": site.url}).json()
    assert "-H" not in plain["command"].split() and plain["auth"] == ""
    assert [c["label"].split(" · ")[0] for c in plain["auth_choices"]] == ["Admin user"]
    authed = client.get(url, params={"target": site.url, "auth": str(pid)}).json()
    cmd = authed["command"]
    assert cmd.startswith("katana -H 'Cookie: «Admin user: Cookie»' -H 'X-CSRF-Token: «Admin user: X-CSRF-Token»' -cos ")
    assert "(logout|account/delete)" in cmd and TOKEN not in cmd and authed["auth"] == str(pid)
    assert any(w.startswith("Runs as Admin user.") for w in authed["warnings"])
    assert any("Never requests: /logout, /account/delete" in w for w in authed["warnings"])
    # ffuf can't skip paths, so it warns.
    ffuf = client.get(f"/engagements/{eid}/modules/ffuf/preview", params={"target": site.url, "auth": str(pid)}).json()
    assert any("ffuf can't be told to skip paths" in w for w in ffuf["warnings"])
    # A profile is only offered on the site it applies to.
    other = client.get(url, params={"target": "https://127.0.0.1", "auth": str(pid)})
    assert other.status_code == 400 and "isn't offered" in other.json()["error"]
    assert client.get(url, params={"target": "https://127.0.0.1"}).json()["auth_choices"] == []


# --- Session checks and jobs ---------------------------------------------------------------------

def test_check_session_button(client, site):
    eid = new_engagement(client, site, name="Auth check")
    pid = add_profile(client, eid, site)
    with session_scope() as session:      # saving checks the session straight away
        assert session.get(AuthProfile, pid).status == "ok"
    r = client.post(f"/engagements/{eid}/auth/{pid}/check").json()
    assert r["ok"] is True and "200, contains “Sign out”" in r["text"]
    assert r["needs_headers"] is True and r["without"].startswith("302 to /login")
    site.valid.clear()
    r = client.post(f"/engagements/{eid}/auth/{pid}/check").json()
    assert r["ok"] is False and r["status"] == "expired"
    page = client.get(f"/engagements/{eid}").text
    assert "Session expired" in page and "Jobs using it are refused" in page
    # The form's check, before saving.
    site.valid.add(TOKEN)
    t = client.post(f"/engagements/{eid}/auth-test", data={"name": "New", "applies_to": site.url, "mode": "headers",
                                                           "headers": f"Cookie: sid={TOKEN}", "check_url": site.url + "/account",
                                                           "check_kind": "contains", "check_text": "Sign out",
                                                           "interval": "5", "on_expiry": "mark"}).json()
    assert t["ok"] is True and t["needs_headers"] is True and TOKEN not in json.dumps(t)


def test_authenticated_job_fills_in_values_and_redacts_them(client, site, probe, tmp_path):
    eid = new_engagement(client, site, name="Auth job")
    pid = add_profile(client, eid, site, interval="0")
    res = client.post(f"/engagements/{eid}/modules/authprobe/run", data={"target": site.url, "auth": str(pid)})
    assert res.status_code == 200, res.text
    job_id = res.json()["job_id"]
    assert wait_for(client, job_id, timeout=30) == "finished"
    with session_scope() as session:
        job = session.get(Job, job_id)
        folder = Path(job.folder)
        assert job.auth_name == "Admin user" and job.summary == "account 200"   # the real cookie logged it in
        titles = [f.title for f in session.exec(select(Finding).where(Finding.job_id == job_id))]
    command = (folder / "command.txt").read_text()
    assert "«Admin user: Cookie»" in command and TOKEN not in command
    log = (folder / "stdout.log").read_text()
    assert "sending Cookie: «Admin user: Cookie»" in log and TOKEN not in log and "csrf-abcdef123" not in log
    assert any("«Admin user: Cookie»" in t for t in titles) and not any(TOKEN in t for t in titles)
    assert TOKEN not in (folder / "findings.json").read_text()
    checks = [json.loads(line) for line in (folder / "session-checks.jsonl").read_text().splitlines()]
    assert [c["when"] for c in checks] == ["before", "after"] and all(c["ok"] for c in checks)
    assert "authentication: Admin user (headers sent: Cookie, X-CSRF-Token)" in (folder / "versions.txt").read_text()
    page = client.get(f"/jobs/{job_id}").text
    assert "🔒 Admin user" in page and "Session checks" in page and TOKEN not in page
    # The raw tool output is kept as the tool wrote it: that's where values can remain (and the export says so).
    assert TOKEN in (folder / "authprobe.json").read_text()
    data = client.get(f"/engagements/{eid}/export.zip").content
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        readme = zf.read("README.txt").decode()
        jobs_csv = zf.read("jobs.csv").decode()
    assert f"Authenticated jobs: #{job_id} (Admin user)" in readme and "Treat this export as sensitive" in readme
    assert "Admin user" in jobs_csv and TOKEN not in jobs_csv


def test_session_expiring_during_a_job_is_recorded_and_marks_later_findings(client, site, probe, monkeypatch):
    monkeypatch.setattr(jobs, "SECONDS_PER_MINUTE", 0.2)     # checks every 0.4 s
    monkeypatch.setenv("AUTHPROBE_SLEEP", "3")
    eid = new_engagement(client, site, name="Auth expiry")
    pid = add_profile(client, eid, site, interval="2")
    timer = threading.Timer(1.2, site.valid.clear)            # the session ends part-way through
    job_id = client.post(f"/engagements/{eid}/modules/authprobe/run", data={"target": site.url, "auth": str(pid)}).json()["job_id"]
    timer.start()
    assert wait_for(client, job_id, timeout=30) == "finished"
    with session_scope() as session:
        job = session.get(Job, job_id)
        assert job.session_ok_at and job.session_failed_at and job.session_ok_at < job.session_failed_at
        assert job.summary.startswith("Admin user's session expired between ")
        assert "may be unauthenticated (1 finding marked)." in job.summary
        marked = {f.title.split(" (")[0]: f.after_session_expired
                  for f in session.exec(select(Finding).where(Finding.job_id == job_id))}
        assert marked == {"Reported at the start": False, "Reported at the end": True}
        assert session.get(AuthProfile, pid).status == "expired"
        folder = Path(job.folder)
    whens = [json.loads(line)["when"] for line in (folder / "session-checks.jsonl").read_text().splitlines()]
    assert whens[0] == "before" and "during" in whens and whens[-1] == "after"
    assert "results from now on may be unauthenticated" in (folder / "stdout.log").read_text()
    page = client.get(f"/jobs/{job_id}").text
    assert "Session expired during the job" in page and "after session expired" in page
    # New jobs with the expired profile are refused until the values are updated.
    res = client.post(f"/engagements/{eid}/modules/authprobe/run", data={"target": site.url, "auth": str(pid)})
    assert res.status_code == 400 and "session expired" in res.json()["error"]


def test_session_expiry_can_stop_the_job(client, site, probe, monkeypatch):
    monkeypatch.setattr(jobs, "SECONDS_PER_MINUTE", 0.2)
    monkeypatch.setenv("AUTHPROBE_SLEEP", "10")
    eid = new_engagement(client, site, name="Auth stop")
    pid = add_profile(client, eid, site, interval="2", on_expiry="stop")
    job_id = client.post(f"/engagements/{eid}/modules/authprobe/run", data={"target": site.url, "auth": str(pid)}).json()["job_id"]
    threading.Timer(1.0, site.valid.clear).start()
    assert wait_for(client, job_id, timeout=30) == "stopped"
    with session_scope() as session:
        job = session.get(Job, job_id)
        assert job.summary.startswith("Stopped: Admin user's session expired between ")
        assert (job.finished_at - job.started_at).total_seconds() < 8


def test_job_refused_when_the_session_is_already_logged_out(client, site, probe):
    eid = new_engagement(client, site, name="Auth refused")
    pid = add_profile(client, eid, site)
    site.valid.clear()
    job_id = client.post(f"/engagements/{eid}/modules/authprobe/run", data={"target": site.url, "auth": str(pid)}).json()["job_id"]
    assert wait_for(client, job_id, timeout=30) == "failed"
    with session_scope() as session:
        job = session.get(Job, job_id)
        assert "session isn't logged in (302 to /login)" in job.error and job.exit_code is None
    assert not [p for p, _ in site.seen if p == "/"]          # the tool never ran


def test_burp_keeps_the_session(client, site, probe, cert):
    proxy = Proxy()
    try:
        proxy.inject = {"Cookie": "sid=burp-token"}           # like a Burp session handling rule
        site.valid.add("burp-token")
        eid = make_engagement(client, name="Auth burp", prod="", nonprod=f"127.0.0.1\n{site.http_url}", proxy=proxy.url)
        pid = add_profile(client, eid, site, name="SSO user", mode="burp", headers="", applies_to=site.http_url,
                          check_url=site.http_url + "/account")
        r = client.post(f"/engagements/{eid}/auth/{pid}/check").json()
        assert r["ok"] is True and any(t.endswith("/account") for m, t in proxy.requests if m == "GET")
        preview = client.get(f"/engagements/{eid}/modules/katana/preview",
                             params={"target": site.http_url, "auth": str(pid)}).json()
        assert " -H " not in preview["command"] and "(logout|account/delete)" in preview["command"]
        assert any("Burp's session handling rules add them" in w for w in preview["warnings"])
        page = client.get(f"/engagements/{eid}").text
        assert "Burp keeps the session" in page
        job_id = client.post(f"/engagements/{eid}/modules/authprobe/run",
                             data={"target": site.http_url, "auth": str(pid)}).json()["job_id"]
        assert wait_for(client, job_id, timeout=30) == "finished"
        with session_scope() as session:
            job = session.get(Job, job_id)
            assert job.auth_mode == "burp" and "-H" not in json.loads(job.command)
        proxy.inject = {}                                      # Burp stopped keeping the session
        assert client.post(f"/engagements/{eid}/auth/{pid}/check").json()["ok"] is False
    finally:
        proxy.close()


# --- Ending, deleting -----------------------------------------------------------------------------

def test_values_cleared_when_the_engagement_ends(client, site):
    eid = new_engagement(client, site, name="Auth clear")
    pid = add_profile(client, eid, site)
    keep = add_profile(client, eid, site, name="Kept", clear_on_end="")
    with session_scope() as session:
        engagement = session.get(Engagement, eid)
        assert auth.clear_ended(session, engagement, today=engagement.end_date) == 0
        assert auth.clear_ended(session, engagement, today=engagement.end_date + timedelta(days=1)) == 1
        cleared, kept = session.get(AuthProfile, pid), session.get(AuthProfile, keep)
        assert cleared.cleared and cleared.headers == "" and kept.headers
        assert "values were cleared" in auth.unusable(cleared, engagement)


def test_deleted_profile_refuses_queued_jobs_and_engagement_delete_removes_profiles(client, site):
    eid = new_engagement(client, site, name="Auth delete")
    pid = add_profile(client, eid, site)
    with session_scope() as session:
        engagement = session.get(Engagement, eid)
        job = Job(engagement_id=eid, module="katana", target=site.url, auth_profile_id=pid, auth_name="Admin user",
                  auth_mode="headers")
        assert auth_start_reason(session.get(AuthProfile, pid), engagement, job) == ""
        assert "no longer exists" in auth_start_reason(None, engagement, job)
        job.auth_mode = "burp"
        assert "was changed" in auth_start_reason(session.get(AuthProfile, pid), engagement, job)
    assert client.post(f"/engagements/{eid}/auth/{pid}/delete").json() == {"deleted": "Admin user"}
    add_profile(client, eid, site, name="Second")
    res = client.post(f"/engagements/{eid}/delete", data={"confirm_name": "Auth delete"}, follow_redirects=False)
    assert res.status_code == 303
    with session_scope() as session:
        assert not session.exec(select(AuthProfile).where(AuthProfile.engagement_id == eid)).all()


def test_engagement_page_clears_ended_profiles(client, site):
    end = (date.today() - timedelta(days=1)).isoformat()
    eid = make_engagement(client, name="Auth ended", prod="", nonprod=f"127.0.0.1\n{site.url}",
                          start=(date.today() - timedelta(days=5)).isoformat(), end=end)
    with session_scope() as session:
        session.add(AuthProfile(engagement_id=eid, name="Old", applies_to=site.url, headers=f"Cookie: sid={TOKEN}"))
        session.commit()
    page = client.get(f"/engagements/{eid}").text
    assert "Values cleared" in page and "Header values cleared when the engagement ended" in page
