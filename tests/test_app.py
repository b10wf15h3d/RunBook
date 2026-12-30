"""End-to-end tests through the web app, using the stand-in tools in tests/fakebin."""
import json
import os
import re
import time
from datetime import date, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app

TODAY = date.today()


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def make_engagement(client, scope="portal.example.test\nhttps://portal.example.test", **extra):
    data = {"name": extra.get("name", "ACME test"), "client": "ACME",
            "start_date": extra.get("start", (TODAY - timedelta(days=1)).isoformat()),
            "end_date": extra.get("end", (TODAY + timedelta(days=3)).isoformat()),
            "scope": scope, "proxy": extra.get("proxy", ""), "kind": extra.get("kind", "web")}
    res = client.post("/engagements", data=data, follow_redirects=False)
    assert res.status_code == 303, res.text
    return int(res.headers["location"].rsplit("/", 1)[1])


def findings_text(client, eid):
    """The Findings tab with every severity shown (info is hidden by default)."""
    return client.get(f"/engagements/{eid}/findings", params={"sev": "unrated,critical,high,medium,low,info"}).text


def services_text(client, eid):
    """The Services tab with every service shown, in scope or not."""
    return client.get(f"/engagements/{eid}/services", params={"scope": "0"}).text


def wait_for(client, job_id, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        page = client.get(f"/jobs/{job_id}").text
        status = page.split('id="job-status" data-status="', 1)[1].split('"', 1)[0]
        if status not in ("queued", "running"):
            return status
        time.sleep(0.2)
    raise AssertionError("job did not finish")


def test_form_validation(client):
    res = client.post("/engagements", data={"name": "", "start_date": "2026-12-10", "end_date": "2026-12-01",
                                            "scope": "ftp://bad", "proxy": "socks"})
    assert "Name is required" in res.text
    assert "End date is before the start date" in res.text
    assert "ftp://bad" in res.text
    assert "Proxy must look like" in res.text


def test_check_target_endpoint(client):
    eid = make_engagement(client)
    ok = client.post(f"/engagements/{eid}/check", data={"target": "https://PORTAL.example.test/x"}).json()
    bad = client.post(f"/engagements/{eid}/check", data={"target": "https://evil.test"}).json()
    assert ok["allowed"] and not bad["allowed"]


def test_full_flow_nmap_feeds_web_modules(client):
    eid = make_engagement(client, scope="portal.example.test", proxy="http://127.0.0.1:8080")
    page = client.get(f"/engagements/{eid}").text
    assert "Nmap" in page and "Feroxbuster" in page and "-T3" in page   # the default timing, in the preview

    preview = client.get(f"/engagements/{eid}/modules/nmap/preview",
                         params={"target": "portal.example.test", "opt_timing": "T4"}).json()
    assert preview["allowed"] and "-T4" in preview["command"]
    assert any("Burp" in w for w in preview["warnings"])

    res = client.post(f"/engagements/{eid}/modules/nmap/run",
                      data={"target": "portal.example.test", "opt_timing": "T4",
                            "expected_command": preview["command"]}).json()
    assert res["matches_preview"], res
    assert wait_for(client, res["job_id"]) == "finished"

    job_page = client.get(f"/jobs/{res['job_id']}").text
    assert "1 host(s) up, 5 open port(s), 3 web service(s)" in job_page
    for name in ("command.txt", "versions.txt", "stdout.log", "nmap.xml", "nmap.txt", "findings.json"):
        assert name in job_page
    command_file = client.get(f"/jobs/{res['job_id']}/files/command.txt").text.strip()
    assert command_file == preview["command"]
    assert "\x1b" not in client.get(f"/jobs/{res['job_id']}/files/stdout.log").text

    # Discovered web services are now targets for the web modules
    page = client.get(f"/engagements/{eid}").text
    assert "https://portal.example.test:8443" in page

    preview = client.get(f"/engagements/{eid}/modules/feroxbuster/preview",
                         params={"target": "https://portal.example.test:8443", "reset": "1"}).json()
    assert "--rate-limit 10" in preview["command"] and "-p http://127.0.0.1:8080" in preview["command"]
    res = client.post(f"/engagements/{eid}/modules/feroxbuster/run",
                      data={"target": "https://portal.example.test:8443"}).json()
    assert wait_for(client, res["job_id"]) == "finished"
    versions = client.get(f"/jobs/{res['job_id']}/files/versions.txt").text
    assert "sha256" in versions and "0.0-fake" in versions

    findings = json.loads(client.get(f"/jobs/{res['job_id']}/files/findings.json").text)
    assert findings["parse_status"] == "ok" and len(findings["findings"]) == 3

    # testssl.sh is only offered HTTPS targets
    page = client.get(f"/engagements/{eid}").text
    testssl_panel = page.split('data-module="testssl"', 1)[1].split('<div class="run-error', 1)[0]
    assert "https://portal.example.test:8443" in testssl_panel and "http://portal.example.test" not in testssl_panel
    bad = client.post(f"/engagements/{eid}/modules/testssl/run", data={"target": "http://portal.example.test"})
    assert bad.status_code == 400

    for module_id in ("whatweb", "nikto", "testssl", "nuclei", "katana", "ffuf", "shcheck"):
        res = client.post(f"/engagements/{eid}/modules/{module_id}/run",
                          data={"target": "https://portal.example.test"}).json()
        assert wait_for(client, res["job_id"]) == "finished"

    page = findings_text(client, eid)
    assert "Potentially sensitive path: /.git/HEAD" in page
    assert "The anti-clickjacking X-Frame-Options header is not present" in page
    assert "ROBOT: VULNERABLE (NOT ok)" in page and "sev-critical" in page
    assert "Git Configuration - Detect" in page
    assert "URL(s) with parameters: candidates for manual testing" in page
    assert "Potentially sensitive path: /backup.zip" in page
    assert "Missing security header: X-Frame-Options" in page

    activity = client.get(f"/engagements/{eid}/activity").text
    assert "job queued" in activity and "job finished" in activity and "scope changed" in activity


def test_run_refuses_out_of_scope_and_bad_options(client):
    eid = make_engagement(client, scope="https://portal.example.test")
    bad_target = client.post(f"/engagements/{eid}/modules/whatweb/run", data={"target": "https://evil.test"})
    assert bad_target.status_code == 400 and "in-scope" in bad_target.json()["error"]
    bad_opt = client.post(f"/engagements/{eid}/modules/whatweb/run",
                          data={"target": "https://portal.example.test", "opt_aggression": "4"})
    assert bad_opt.status_code == 400
    # A URL scope entry doesn't allow port scanning the host
    no_host = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "portal.example.test"})
    assert no_host.status_code == 400


def test_run_refused_outside_dates(client):
    past = TODAY - timedelta(days=10)
    eid = make_engagement(client, name="Old", start=past.isoformat(), end=(past + timedelta(days=2)).isoformat())
    res = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "portal.example.test"})
    assert res.status_code == 400 and "ended" in res.json()["error"]


def test_parse_failure_is_never_clean(client):
    os.environ["FAKE_NIKTO_FIXTURE"] = "nikto_malformed.json"
    try:
        eid = make_engagement(client, name="Parse fail")
        res = client.post(f"/engagements/{eid}/modules/nikto/run", data={"target": "https://portal.example.test"}).json()
        assert wait_for(client, res["job_id"]) == "finished"
        page = client.get(f"/jobs/{res['job_id']}").text
        assert "Parse failed: check raw output" in page
    finally:
        del os.environ["FAKE_NIKTO_FIXTURE"]


def test_stop_and_stop_all(client):
    os.environ["FAKE_DELAY"] = "0.5"
    os.environ["FAKE_LINES"] = "40"
    try:
        eid = make_engagement(client, name="Stopping")
        first = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "portal.example.test"}).json()
        second = client.post(f"/engagements/{eid}/modules/whatweb/run",
                             data={"target": "https://portal.example.test"}).json()
        time.sleep(1.5)
        status = client.get(f"/engagements/{eid}/status").json()
        assert [j["id"] for j in status["running"]] == [first["job_id"]]
        assert [j["id"] for j in status["queued"]] == [second["job_id"]]
        assert client.post("/stop-all").json()["stopped"] == 2
        assert wait_for(client, first["job_id"]) == "stopped"
        assert wait_for(client, second["job_id"]) == "stopped"
        log = client.get(f"/jobs/{first['job_id']}/files/stdout.log").text
        assert "line 1 of 40" in log and "line 40 of 40" not in log
    finally:
        del os.environ["FAKE_DELAY"], os.environ["FAKE_LINES"]


def test_stream_replays_output(client):
    eid = make_engagement(client, name="Stream")
    res = client.post(f"/engagements/{eid}/modules/whatweb/run", data={"target": "https://portal.example.test"}).json()
    wait_for(client, res["job_id"])
    with client.stream("GET", f"/jobs/{res['job_id']}/stream") as stream:
        body = "".join(stream.iter_text())
    assert "line 5 of 5" in body and "event: end" in body


def test_triage_update(client):
    eid = make_engagement(client, name="Triage")
    res = client.post(f"/engagements/{eid}/modules/nikto/run", data={"target": "https://portal.example.test"}).json()
    wait_for(client, res["job_id"])
    findings = json.loads(client.get(f"/jobs/{res['job_id']}/files/findings.json").text)
    assert findings["findings"]
    page = client.get(f"/jobs/{res['job_id']}").text
    finding_id = int(page.split('class="triage" data-id="', 1)[1].split('"', 1)[0])
    assert client.post(f"/findings/{finding_id}", data={"triage": "confirmed"}).json()["triage"] == "confirmed"
    assert client.post(f"/findings/{finding_id}", data={"triage": "bogus"}).status_code == 400


def test_file_route_blocks_traversal(client):
    eid = make_engagement(client, name="Files")
    res = client.post(f"/engagements/{eid}/modules/whatweb/run", data={"target": "https://portal.example.test"}).json()
    wait_for(client, res["job_id"])
    assert client.get(f"/jobs/{res['job_id']}/files/..%2F..%2Fconfig.toml").status_code == 404


def _job_folder(client, job_id):
    page = client.get(f"/jobs/{job_id}").text
    return Path(page.split('Evidence folder: <span class="mono">', 1)[1].split("<", 1)[0])


def test_delete_engagement_keeps_evidence_by_default(client):
    eid = make_engagement(client, name="Delete me")
    res = client.post(f"/engagements/{eid}/modules/whatweb/run", data={"target": "https://portal.example.test"}).json()
    wait_for(client, res["job_id"])
    folder = _job_folder(client, res["job_id"])
    assert folder.is_dir()

    wrong = client.post(f"/engagements/{eid}/delete", data={"confirm_name": "delete me"}, follow_redirects=False)
    assert wrong.headers["location"] == f"/engagements/{eid}/edit?delete_error=name#delete"
    page = client.get(wrong.headers["location"]).text
    assert "<details open>" in page and "The name you typed didn't match. Nothing was deleted." in page
    assert client.get(f"/engagements/{eid}").status_code == 200

    ok = client.post(f"/engagements/{eid}/delete", data={"confirm_name": "Delete me"}, follow_redirects=True)
    assert "Deleted engagement <strong>Delete me</strong>" in ok.text and "raw evidence was kept" in ok.text
    assert client.get(f"/engagements/{eid}").status_code == 404
    assert client.get(f"/jobs/{res['job_id']}").status_code == 404
    assert folder.is_dir()


def test_delete_engagement_is_on_the_edit_page_only(client):
    eid = make_engagement(client, name="Where is delete")
    edit = client.get(f"/engagements/{eid}/edit").text
    assert 'id="delete"' in edit and f'action="/engagements/{eid}/delete"' in edit and "0 job records" in edit
    assert "<details open>" not in edit                       # closed until it's wanted
    for path in ("", "/jobs", "/findings"):
        assert f"/engagements/{eid}/delete" not in client.get(f"/engagements/{eid}{path}").text
    assert 'id="delete"' not in client.get("/engagements/new").text       # nothing to delete yet
    # Still there when a save is refused
    refused = client.post(f"/engagements/{eid}", data={"name": "Where is delete", "start_date": "2026-02-01",
                                                       "end_date": "2026-01-01", "kind": "web", "scope": "a.example.test"})
    assert "Fix these before saving" in refused.text and 'id="delete"' in refused.text


def test_delete_engagement_with_evidence_only_removes_job_folders(client):
    eid = make_engagement(client, name="Delete evidence")
    res = client.post(f"/engagements/{eid}/modules/nikto/run", data={"target": "https://portal.example.test"}).json()
    wait_for(client, res["job_id"])
    folder = _job_folder(client, res["job_id"])
    engagement_root = folder.parent.parent
    keep = engagement_root / "my-notes.txt"
    keep.write_text("not RunBook's file")

    ok = client.post(f"/engagements/{eid}/delete", data={"confirm_name": "Delete evidence", "delete_evidence": "1"},
                     follow_redirects=True)
    assert "evidence folders were deleted" in ok.text
    assert not folder.exists() and not folder.parent.exists()   # job folder and empty module folder gone
    assert keep.exists()                                       # other files untouched


def test_delete_refused_while_job_active(client):
    os.environ["FAKE_DELAY"] = "0.5"
    os.environ["FAKE_LINES"] = "20"
    try:
        eid = make_engagement(client, name="Busy")
        res = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "portal.example.test"}).json()
        time.sleep(1)
        refused = client.post(f"/engagements/{eid}/delete", data={"confirm_name": "Busy"}, follow_redirects=False)
        assert "delete_error=active" in refused.headers["location"]
        assert client.get(f"/engagements/{eid}").status_code == 200
        client.post(f"/jobs/{res['job_id']}/stop")
        wait_for(client, res["job_id"])
    finally:
        del os.environ["FAKE_DELAY"], os.environ["FAKE_LINES"]


def test_display_mode_lives_in_settings(client):
    home = client.get("/").text
    # The theme toggle has moved off the top bar into Settings → Display mode.
    assert 'id="theme-toggle"' not in home
    assert 'localStorage.getItem("runbook-theme")' in home   # saved theme still applied before paint
    settings = client.get("/settings").text
    assert 'id="theme-select"' in settings
    assert '<option value="system">System</option>' in settings
    assert '<option value="light">Light</option>' in settings
    assert '<option value="dark">Dark</option>' in settings


def test_settings_page_has_concurrency_and_tool_check(client):
    page = client.get("/settings").text
    assert 'id="concurrency"' in page                        # the live concurrency control
    assert "Display mode" in page and "Concurrent scans" in page
    assert 'href="/tools"' in page                           # Tool check reachable from Settings
    assert 'href="/settings"' in client.get("/").text        # cog links to Settings from every page


def test_tool_check_page(client):
    page = client.get("/tools?refresh=1").text
    for name in ("Nmap", "httpx", "Katana", "wafw00f", "WhatWeb", "shcheck", "testssl.sh", "Nikto", "Nuclei",
                 "Feroxbuster", "ffuf", "ssh-audit", "SMTP", "Mail DNS records", "Nmap UDP", "WPScan", "droopescan",
                 "JoomScan", "Nuclei (network)", "Web checks", "subfinder", "FTP", "RDP", "SNMP",
                 "SMB (enum4linux-ng)", "NetExec SMB", "NetExec FTP", "NetExec RDP", "NetExec NFS",
                 "MySQL", "PostgreSQL",
                 "VNC", "Telnet", "NTP", "IPMI", "NetExec WinRM", "MSSQL", "Redis", "MongoDB",
                 "Rsync", "LDAP", "DNS (dnsrecon)", "ike-scan"):
        assert f'<span class="tool-user">{name}</span>' in page
    # One row per program, however many modules use it
    assert page.count("<strong>nmap</strong>") == 1 and page.count("<strong>nxc</strong>") == 1
    assert "shcheck 1.7" in page and "0.0-fake" in page
    assert "Not found:" not in page and "programs are ready." in page
    assert "Results folder" in page and "Wordlist folder" in page


def test_tool_check_reports_missing_flags(client):
    os.environ["FAKE_HELP"] = "-u -w -mc only"
    try:
        page = client.get("/tools?refresh=1").text
        assert "Not found: -e -ac -recursion" in page
        assert "need attention." in page and re.search(r"Used by [^.<]*\bSMTP\b[^<]* This version", page)     # which modules are affected
        assert page.count("Not found: -sT -Pn -p --script -oX -oN<") == 1      # once, however many modules use them
    finally:
        del os.environ["FAKE_HELP"]
        client.get("/tools?refresh=1")


def test_flags_in_shorthand_help():
    """Nmap's help lists its scan types and output formats as one word."""
    from app.toolcheck import flag_present
    text = ("  -sS/sT/sA/sW/sM: TCP SYN/Connect()/ACK/Window/Maimon scans\n  -n/-R: Never do DNS resolution\n"
            "  -oN/-oX/-oS/-oG <file>: Output scan\n  --min-hostgroup/max-hostgroup <size>: Group sizes\n -recursion-depth 2")
    for flag in ("-sS", "-sT", "-sM", "-R", "-oX", "--min-hostgroup", "--max-hostgroup"):
        assert flag_present(flag, text), flag
    for flag in ("-sU", "--sT", "-max-hostgroup", "-Connect", "-s", "-recursion"):
        assert not flag_present(flag, text), flag


@pytest.fixture
def missing_tool(client):
    """A module whose tool isn't installed, so the page offers to install it."""
    from app import registry, toolcheck
    from modules.base import Module

    class NotATool(Module):
        id = "notatool"
        name = "NotATool"
        binary = "notatool"
        apt_package = "notatool"
        order = 999

    registry.register(NotATool())
    toolcheck.clear_cache()
    yield NotATool
    registry._modules.pop("notatool", None)
    installed = Path(os.environ["FAKE_INSTALL_DIR"]) / "notatool"
    installed.unlink(missing_ok=True)
    toolcheck.clear_cache()


def test_tool_check_puts_problems_first(client, missing_tool):
    page = client.get("/tools?refresh=1").text
    assert re.search(r"<strong>1 of \d+ programs needs attention.</strong>", page)
    assert re.findall(r"<td><strong>([^<]+)</strong></td>", page)[0] == "notatool"


def wait_for_install(timeout=15):
    from app.toolcheck import installer
    end = time.time() + timeout
    while installer.running and time.time() < end:
        time.sleep(0.1)
    return installer.status


def test_install_missing_tool(client, missing_tool):
    page = client.get("/tools").text
    assert 'action="/tools/install/notatool"' in page
    res = client.post("/tools/install/notatool", follow_redirects=False)
    assert res.status_code == 303 and "error" not in res.headers["location"]
    assert wait_for_install() == "done"
    page = client.get("/tools").text
    assert "Installing notatool" in page and ">Installed</span>" in page
    assert "Setting up notatool (1.0-fake)" in page
    assert 'action="/tools/install/notatool"' not in page   # now installed, so no button
    # App-wide events go to App activity, not to an engagement's log.
    assert "tool installed" in client.get("/activity").text
    eid = make_engagement(client, name="Install log")
    assert "tool installed" not in client.get(f"/engagements/{eid}/activity").text
    # The install log is kept with RunBook's logs, not in the client evidence folder.
    from app.config import settings
    from app.toolcheck import installer
    assert installer.log_path.parent == settings.logs_dir / "installs"
    assert not (settings.results_dir / "_installs").exists()


def test_install_failure_is_reported(client, missing_tool):
    os.environ["FAKE_APT_FAIL"] = "1"
    try:
        client.post("/tools/install/notatool")
        assert wait_for_install() == "failed"
        page = client.get("/tools").text
        assert ">Failed</span>" in page and "Unable to locate package notatool" in page
    finally:
        del os.environ["FAKE_APT_FAIL"]


def test_without_sudo_rule_shows_manual_command(client, missing_tool, monkeypatch):
    from app import toolcheck
    monkeypatch.setattr(toolcheck.os, "geteuid", lambda: 1000)   # behave as a normal user
    monkeypatch.setenv("FAKE_SUDO_DENY", "1")
    page = client.get("/tools").text
    assert 'action="/tools/install/notatool"' not in page
    assert "sudo apt update &amp;&amp; sudo apt install -y notatool" in page
    assert "bash setup.sh" in page
    res = client.post("/tools/install/notatool", follow_redirects=True)
    assert "isn&#39;t allowed to install packages" in res.text


def test_install_with_sudo_rule_as_normal_user(client, missing_tool, monkeypatch):
    from app import toolcheck
    monkeypatch.setattr(toolcheck.os, "geteuid", lambda: 1000)
    assert toolcheck.install_commands("notatool")[1][:2] == ["sudo", "-n"]
    assert 'action="/tools/install/notatool"' in client.get("/tools").text
    client.post("/tools/install/notatool")
    assert wait_for_install() == "done"


def test_install_refuses_other_packages(client):
    res = client.post("/tools/install/netcat-traditional", follow_redirects=True)
    assert "isn&#39;t a package RunBook installs" in res.text


def test_shcheck_saves_raw_output_file(client):
    eid = make_engagement(client, name="Headers")
    res = client.post(f"/engagements/{eid}/modules/shcheck/run", data={"target": "https://portal.example.test"}).json()
    assert wait_for(client, res["job_id"]) == "finished"
    raw = client.get(f"/jobs/{res['job_id']}/files/shcheck.out").text
    assert raw.lstrip().startswith("shcheck stand-in starting") and '"missing": ["X-Frame-Options"' in raw
    page = client.get(f"/jobs/{res['job_id']}").text
    assert "5 missing, 2 insecure, 3 present" in page


def test_pipx_install(client, monkeypatch):
    from app import registry, toolcheck
    from modules.base import Module

    class PyTool(Module):
        id = "pytool"
        name = "PyTool"
        binary = "pytool"
        pipx_package = "pytool"
        order = 998

    registry.register(PyTool())
    toolcheck.clear_cache()
    monkeypatch.setattr(toolcheck.os, "geteuid", lambda: 1000)
    monkeypatch.setenv("FAKE_SUDO_DENY", "1")   # pipx needs no sudo
    try:
        assert toolcheck.install_commands("pytool")[0][1:] == ["install", "pytool"]
        page = client.get("/tools").text
        assert 'action="/tools/install/pytool"' in page
        client.post("/tools/install/pytool")
        assert wait_for_install() == "done"
        assert ">Installed</span>" in client.get("/tools").text
    finally:
        registry._modules.pop("pytool", None)
        (Path(os.environ["FAKE_INSTALL_DIR"]) / "pytool").unlink(missing_ok=True)
        toolcheck.clear_cache()


# --- fixes from the code review --------------------------------------------------

def test_stop_while_recording_version_stops_before_tool_starts(client):
    os.environ["FAKE_VERSION_DELAY"] = "2"
    try:
        eid = make_engagement(client, name="Stop early")
        res = client.post(f"/engagements/{eid}/modules/whatweb/run", data={"target": "https://portal.example.test"}).json()
        time.sleep(0.7)
        assert client.post(f"/jobs/{res['job_id']}/stop").json()["stopped"] is True
        assert wait_for(client, res["job_id"]) == "stopped"
        assert "stand-in starting" not in client.get(f"/jobs/{res['job_id']}/files/stdout.log").text
        assert "Stopped before the tool started" in client.get(f"/jobs/{res['job_id']}").text
    finally:
        del os.environ["FAKE_VERSION_DELAY"]


def test_queued_job_rechecks_scope_when_it_starts(client):
    os.environ["FAKE_DELAY"] = "0.4"
    os.environ["FAKE_LINES"] = "8"
    try:
        eid = make_engagement(client, name="Rescope", scope="portal.example.test\nhttps://portal.example.test")
        first = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "portal.example.test"}).json()
        queued = client.post(f"/engagements/{eid}/modules/whatweb/run",
                             data={"target": "https://portal.example.test"}).json()
        # Take the host out of scope while the WhatWeb job waits in the queue.
        today = TODAY
        client.post(f"/engagements/{eid}", data={
            "name": "Rescope", "client": "ACME", "start_date": (today - timedelta(days=1)).isoformat(),
            "end_date": (today + timedelta(days=3)).isoformat(), "scope": "other.example.test", "kind": "web"})
        wait_for(client, first["job_id"])
        assert wait_for(client, queued["job_id"]) == "failed"
        page = client.get(f"/jobs/{queued['job_id']}").text
        assert "Refused when the job was due to start: Not in scope" in page
    finally:
        del os.environ["FAKE_DELAY"], os.environ["FAKE_LINES"]


def test_renaming_engagement_keeps_evidence_folder(client):
    eid = make_engagement(client, name="Before rename")
    a = client.post(f"/engagements/{eid}/modules/whatweb/run", data={"target": "https://portal.example.test"}).json()
    wait_for(client, a["job_id"])
    today = TODAY
    client.post(f"/engagements/{eid}", data={
        "name": "After rename", "client": "ACME", "start_date": (today - timedelta(days=1)).isoformat(),
        "end_date": (today + timedelta(days=3)).isoformat(), "scope": "portal.example.test\nhttps://portal.example.test", "kind": "web"})
    b = client.post(f"/engagements/{eid}/modules/whatweb/run", data={"target": "https://portal.example.test"}).json()
    wait_for(client, b["job_id"])
    root_a = _job_folder(client, a["job_id"]).parent.parent
    root_b = _job_folder(client, b["job_id"]).parent.parent
    assert root_a == root_b and root_a.name == f"before-rename-{eid}"


def test_installer_never_stuck(client, missing_tool, monkeypatch):
    from app import toolcheck

    def boom(package):
        raise RuntimeError("simulated failure")
    monkeypatch.setattr(toolcheck, "install_commands", boom)
    client.post("/tools/install/notatool")
    assert wait_for_install() == "failed"
    assert "Install failed unexpectedly: simulated failure" in client.get("/tools").text


def test_stop_everything_logged_in_each_engagement(client):
    os.environ["FAKE_DELAY"] = "0.4"
    os.environ["FAKE_LINES"] = "10"
    try:
        a = make_engagement(client, name="Stop all A")
        b = make_engagement(client, name="Stop all B")
        running = client.post(f"/engagements/{a}/modules/nmap/run", data={"target": "portal.example.test"}).json()
        queued = client.post(f"/engagements/{b}/modules/whatweb/run",
                             data={"target": "https://portal.example.test"}).json()
        time.sleep(0.8)
        client.post("/stop-all")
        wait_for(client, running["job_id"])
        assert f"Job #{queued['job_id']} removed from queue by Stop everything" in \
            client.get(f"/engagements/{b}/activity").text
        assert "stop everything" not in client.get(f"/engagements/{a}/activity").text
        assert "stop everything" in client.get("/activity").text
    finally:
        del os.environ["FAKE_DELAY"], os.environ["FAKE_LINES"]


def test_deleted_engagement_not_shown_in_other_engagements_logs(client):
    keep = make_engagement(client, name="Client keep")
    gone = make_engagement(client, name="Client secret name")
    client.post(f"/engagements/{gone}/delete", data={"confirm_name": "Client secret name"})
    assert "Client secret name" not in client.get(f"/engagements/{keep}/activity").text
    assert "Client secret name" in client.get("/activity").text


def test_engagement_form_has_txt_only_upload(client):
    page = client.get("/engagements/new").text
    assert page.count('class="scope-upload"') == 1
    assert page.count('accept=".txt,text/plain"') == 1
    assert 'data-target="scope-targets"' in page and 'id="scope-targets"' in page


def test_delete_from_engagements_list(client):
    eid = make_engagement(client, name="List delete")
    page = client.get("/").text
    assert f'data-id="{eid}" data-name="List delete"' in page and 'id="delete-dialog"' in page

    wrong = client.post(f"/engagements/{eid}/delete", data={"confirm_name": "nope", "return_to": "index"},
                        follow_redirects=True)
    assert str(wrong.url).endswith(f"/?delete_error=name&engagement={eid}")
    assert "didn't match <strong>List delete</strong>" in wrong.text

    ok = client.post(f"/engagements/{eid}/delete", data={"confirm_name": "List delete", "return_to": "index"},
                     follow_redirects=True)
    assert "Deleted engagement <strong>List delete</strong>" in ok.text
    assert f'data-id="{eid}"' not in ok.text


def test_delete_from_list_refused_while_job_active(client):
    os.environ["FAKE_DELAY"] = "0.5"
    os.environ["FAKE_LINES"] = "20"
    try:
        eid = make_engagement(client, name="List busy")
        res = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "portal.example.test"}).json()
        time.sleep(0.8)
        page = client.get("/").text
        assert f'data-id="{eid}" data-name="List busy"' in page and 'data-active="1"' in page
        refused = client.post(f"/engagements/{eid}/delete", data={"confirm_name": "List busy", "return_to": "index"},
                              follow_redirects=True)
        assert "has a queued or running job" in refused.text
        client.post(f"/jobs/{res['job_id']}/stop")
        wait_for(client, res["job_id"])
    finally:
        del os.environ["FAKE_DELAY"], os.environ["FAKE_LINES"]


def test_wordlist_panels_show_options_when_no_wordlists(client, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "wordlist_dirs", ["/nonexistent/wordlists"])
    eid = make_engagement(client, name="No wordlists")
    page = client.get(f"/engagements/{eid}").text
    for mid in ("feroxbuster", "ffuf"):
        panel = page.split(f'data-module="{mid}"', 1)[1].split('class="panel"', 1)[0]
        assert panel.count("<select") >= 5                       # target and options still shown
        assert '<option value="">None found</option>' in panel
        assert "No wordlists found. Install SecLists" in panel
        run_button = panel.split('class="button run"', 1)[1].split(">", 1)[0]
        assert "disabled" in run_button
        preview = client.get(f"/engagements/{eid}/modules/{mid}/preview",
                             params={"target": "https://portal.example.test"}).json()
        assert preview["blocked"] and preview["command"]
        res = client.post(f"/engagements/{eid}/modules/{mid}/run", data={"target": "https://portal.example.test"})
        assert res.status_code == 400 and "No wordlists found" in res.json()["error"]


@pytest.fixture
def uninstalled_module(client):
    """A complete web module whose tool isn't installed."""
    from app import registry, toolcheck
    from modules.base import Choice, Module, Option

    class Ghost(Module):
        id = "ghost"
        name = "Ghost"
        binary = "ghost-tool"
        apt_package = "ghost-tool"
        target_type = "url"
        order = 997

        def options(self):
            return [Option("speed", "Speed", [Choice("slow", "Slow"), Choice("fast", "Fast")], default="slow")]

        def build_command(self, target, opts, ctx):
            return ["ghost-tool", "--speed", opts["speed"], target]

    registry.register(Ghost())
    toolcheck.clear_cache()
    yield
    registry._modules.pop("ghost", None)
    toolcheck.clear_cache()


def test_not_installed_warning_for_any_module(client, uninstalled_module):
    eid = make_engagement(client, name="Ghost check")
    page = client.get(f"/engagements/{eid}").text
    # Ghost is the last panel, so bound the region before the dock (whose live-job switcher is a <select>).
    panel = page.split('data-module="ghost"', 1)[1].split('class="panel"', 1)[0].split('id="dock"', 1)[0]
    assert "Ghost isn't installed (ghost-tool isn't on PATH)" in panel
    assert '<a href="/tools">Install it from Tool check</a>' in panel
    assert panel.count("isn't installed (") == 1                           # one warning, not two
    run_button = panel.split('class="button run"', 1)[1].split(">", 1)[0]
    assert 'disabled title="Ghost isn\'t installed"' in run_button        # Run disabled
    assert panel.count("<select") == 2                                       # options still shown
    preview = client.get(f"/engagements/{eid}/modules/ghost/preview",
                         params={"target": "https://portal.example.test"}).json()
    assert preview["installed"] is False and preview["command"].startswith("ghost-tool --speed slow")
    res = client.post(f"/engagements/{eid}/modules/ghost/run", data={"target": "https://portal.example.test"})
    assert res.status_code == 400 and "not installed" in res.json()["error"]

    # Installed modules show no warning and Run is enabled
    whatweb = page.split('data-module="whatweb"', 1)[1].split('class="panel"', 1)[0]
    assert 'class="note note-danger not-installed" hidden' in whatweb
    assert 'disabled title=' not in whatweb.split('class="button run"', 1)[1].split(">", 1)[0]


def test_httpx_updates_services_and_web_targets(client):
    eid = make_engagement(client, name="Probe flow", scope="portal.example.test")
    nmap = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "portal.example.test"}).json()
    wait_for(client, nmap["job_id"])
    # httpx is given the web services Nmap found
    preview = client.get(f"/engagements/{eid}/modules/httpx/preview", params={"target": "portal.example.test"}).json()
    assert ("-u http://portal.example.test,https://portal.example.test,https://portal.example.test:8443"
            in preview["command"])
    res = client.post(f"/engagements/{eid}/modules/httpx/run", data={"target": "portal.example.test"}).json()
    assert wait_for(client, res["job_id"]) == "finished"

    page = client.get(f"/engagements/{eid}").text
    nikto = page.split('data-module="nikto"', 1)[1].split('class="panel"', 1)[0]
    # Port 3000 looked like "ppp" to Nmap; httpx found a web app there, so it's now a web target
    assert "http://portal.example.test:3000 · HTTP 302 · Grafana</option>" in nikto
    assert "https://portal.example.test · HTTP 200 · Customer Portal</option>" in nikto
    assert "https://portal.example.test:8443 · no HTTP response</option>" in nikto
    services = services_text(client, eid)
    assert "Grafana" in services and "No response" in services


def test_services_tab_links_to_each_tools_stdout_log(client):
    eid = make_engagement(client, name="Output links", scope="portal.example.test")
    nmap = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "portal.example.test"}).json()
    wait_for(client, nmap["job_id"])
    target = "https://portal.example.test"
    res = client.post(f"/engagements/{eid}/modules/nikto/run", data={"target": target}).json()
    assert wait_for(client, res["job_id"]) == "finished"
    services = services_text(client, eid)
    # The Tool output column names the tool (plain) and links to that run's stdout.log.
    assert "Tool output" in services
    assert f'<span class="tool">Nikto</span> <a href="/jobs/{res["job_id"]}/files/stdout.log"' in services
    # A service with nothing run on it says so rather than showing a dead link.
    assert "— not run yet" in services


def test_wafw00f_detection_warns_other_web_modules(client):
    eid = make_engagement(client, name="WAF flow")
    target = "https://portal.example.test"
    before = client.get(f"/engagements/{eid}/modules/nikto/preview", params={"target": target}).json()
    assert not any("WAF" in w for w in before["warnings"])
    res = client.post(f"/engagements/{eid}/modules/wafw00f/run", data={"target": target}).json()
    assert wait_for(client, res["job_id"]) == "finished"
    after = client.get(f"/engagements/{eid}/modules/nikto/preview", params={"target": target}).json()
    assert any("wafw00f detected a WAF in front of this target (Cloudflare (Cloudflare Inc.), Generic)" in w
               for w in after["warnings"])
    other = client.get(f"/engagements/{eid}/modules/nikto/preview", params={"target": "http://portal.example.test"}).json()
    assert not any("WAF" in w for w in other["warnings"])     # only for the target wafw00f checked


@pytest.mark.parametrize("headers", [{"Origin": "https://evil.example"}, {"Origin": "null"},
                                     {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}])
def test_csrf_middleware_covers_all_post_routes(client, headers):
    """CSRF protection applies to every POST endpoint, not just backups."""
    eid = make_engagement(client, name="CSRF check")
    # Module run endpoint
    assert client.post(f"/engagements/{eid}/modules/nmap/run",
                       data={"target": "portal.example.test"}, headers=headers).status_code == 403
    # Job stop
    assert client.post("/jobs/9999/stop", headers=headers).status_code == 403
    # Stop all
    assert client.post("/stop-all", headers=headers).status_code == 403
    # Finding triage
    assert client.post(f"/findings/9999", data={"triage": "confirmed"}, headers=headers).status_code == 403
    # Tool install
    assert client.post("/tools/install/nmap", headers=headers).status_code == 403


def test_csrf_allows_same_origin_posts(client):
    """Same-origin requests pass the CSRF check."""
    headers = {"Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"}
    # GET endpoints still work without origin headers (baseline sanity)
    assert client.get("/").status_code == 200
    # Same-origin POST to create engagement should work
    res = client.post("/engagements", data={
        "name": "Same-origin test", "client": "Test", "kind": "web",
        "start_date": (TODAY - timedelta(days=1)).isoformat(),
        "end_date": (TODAY + timedelta(days=3)).isoformat(),
        "scope": "example.test"
    }, headers=headers, follow_redirects=False)
    assert res.status_code == 303


def test_setup_installs_every_packaged_tool():
    """setup.sh, its sudo rule and the README's two lists cover every apt package a tool needs."""
    from app.registry import all_modules
    root = Path(__file__).resolve().parent.parent
    setup, readme = (root / "setup.sh").read_text(), (root / "README.md").read_text()
    tools = re.search(r"^TOOLS=\((.*?)^\)", setup, re.S | re.M)[1].split()
    rule = re.search(r'^PACKAGES="([^"]+)"', setup, re.M)[1].split()
    lists = [m.split() for m in re.findall(r"`(nmap httpx-toolkit [^`]+)`", readme)]
    assert len(lists) == 2
    for m in all_modules():
        if not m.apt_package or not type(m).__module__.startswith("modules."):
            continue
        assert any(t.endswith(f":{m.apt_package}") for t in tools), f"setup.sh doesn't install {m.apt_package}"
        assert m.apt_package in rule, f"the sudo rule doesn't cover {m.apt_package}"
        assert all(m.apt_package in packages for packages in lists), f"the README doesn't list {m.apt_package}"
