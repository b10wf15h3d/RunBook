"""Faults found in the code review of December 2026, and the behaviour that replaced them."""
import errno
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlmodel import select

from app import db
from app.config import settings
from app.db import session_scope
from app.export import _csv
from app.issues import attach
from app.jobs import JobRunner, LineSplitter, runner
from app.main import app
from app.merge import issue_key, merge_findings
from app.models import Finding, Job, Service
from app.registry import all_modules
from app.scope import ScopeError, in_scope, normalise, unsafe_path
from modules import _netexec
from modules.base import Context, Coverage, ParseError
from modules.dns import module as dns
from modules.feroxbuster import module as ferox
from modules.ikescan import module as ikescan
from modules.katana import module as katana
from modules.memcached import module as memcached
from modules.netexec import module as nxc_smb
from modules.netexec_ftp import module as nxc_ftp
from modules.netexec_rdp import module as nxc_rdp
from modules.netexec_winrm import module as nxc_winrm
from modules.nikto import module as nikto
from modules.nmap import module as nmap
from modules.nuclei import module as nuclei
from modules.redis import module as redis
from modules.smb import module as smb
from modules.subfinder import module as subfinder
from modules.testssl import module as testssl
from test_app import make_engagement, wait_for
from tools import runbook_webcheck

FIXTURES = Path(__file__).parent / "fixtures"
ALL = "critical,high,medium,low,unrated,info"


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def alive(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def add_findings(eid, job_id, *findings) -> list[int]:
    """Save findings as a job does."""
    with session_scope() as session:
        rows = [Finding(engagement_id=eid, job_id=job_id, **f) for f in findings]
        session.add_all(rows)
        session.commit()
        attach(session, eid, rows)
        return [r.id for r in rows]


def issues(client, eid) -> dict[str, dict]:
    return {i["issue_id"]: i for i in client.get(f"/engagements/{eid}/findings.json").json()["issues"]}


# --- F03: a fault in RunBook must not leave the tool running -------------------------

@pytest.mark.parametrize("fault", ["disk full", "database locked"])
def test_a_fault_while_a_tool_runs_stops_the_tool(client, monkeypatch, fault):
    monkeypatch.setenv("FAKE_DELAY", "0.3")
    monkeypatch.setenv("FAKE_LINES", "100")
    started = []
    popen = subprocess.Popen

    def record(*args, **kwargs):
        proc = popen(*args, **kwargs)
        if kwargs.get("start_new_session"):
            started.append(proc.pid)
        return proc

    monkeypatch.setattr("app.jobs.subprocess.Popen", record)
    if fault == "disk full":
        def full(*_):
            raise OSError(errno.ENOSPC, "No space left on device")
        monkeypatch.setattr("app.jobs.LineSplitter.feed", full)
    else:
        real = JobRunner._execute

        def locked(self, *args, **kwargs):
            from contextlib import contextmanager

            @contextmanager
            def broken():
                raise RuntimeError("database is locked")
                yield
            monkeypatch.setattr("app.jobs.session_scope", broken)
            try:
                return real(self, *args, **kwargs)
            finally:
                monkeypatch.setattr("app.jobs.session_scope", session_scope)
        monkeypatch.setattr(JobRunner, "_execute", locked)
    eid = make_engagement(client, name=f"Fault {fault}", scope="fault.example.test")
    job = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "fault.example.test"}).json()["job_id"]
    assert wait_for(client, job) == "failed"
    assert started and not any(alive(pid) for pid in started)


def test_a_job_is_not_started_on_a_full_disk(client, monkeypatch):
    monkeypatch.setattr("app.jobs.free_space", lambda folder: 5 * 1024 * 1024)
    eid = make_engagement(client, name="Full disk", scope="full.example.test")
    job = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "full.example.test"}).json()["job_id"]
    assert wait_for(client, job) == "failed"
    assert "only 5 MB is free" in client.get(f"/jobs/{job}").text


# --- F04: paths that climb out of the scope ------------------------------------------

CLIMBS = ("/shop/../admin", "/shop/%2e%2e/admin", "/shop/%252e%252e/admin", "/shop/..%2fadmin", "/shop/..;/admin",
          "/shop/\\..\\admin", "/shop/%2E%2E%5cadmin", "/shop/./x")
PLAIN = ("/shop/a.b", "/.well-known/security.txt", "/shop/a..b", "/shop/...", "/shop/100%25")


def test_a_path_that_climbs_out_is_never_in_scope(client):
    for path in CLIMBS:
        assert unsafe_path(path) and runbook_webcheck.unsafe_path(path), path
        with pytest.raises(ScopeError):
            normalise("https://shop.example.test" + path)
        assert not runbook_webcheck.beneath("https://shop.example.test" + path, "https://shop.example.test/shop"), path
    for path in PLAIN:
        assert not unsafe_path(path) and not runbook_webcheck.unsafe_path(path), path
        normalise("https://shop.example.test" + path)
    eid = make_engagement(client, name="Climb", scope="https://shop.example.test/shop")
    res = client.post(f"/engagements/{eid}/modules/nikto/run", data={"target": "https://shop.example.test/shop/%2e%2e/admin"})
    assert res.status_code == 400


def test_a_stored_entry_that_is_no_longer_valid_allows_nothing_and_breaks_no_page(client):
    from app.models import ScopeEntry
    eid = make_engagement(client, name="Old entry", scope="https://old.example.test/a")
    with session_scope() as session:
        session.add(ScopeEntry(engagement_id=eid, value="https://old.example.test/a/../b"))
        session.commit()
        entries = list(session.exec(select(ScopeEntry).where(ScopeEntry.engagement_id == eid)))
        assert not in_scope(entries, normalise("https://old.example.test/b"))
    for tab in ("", "/services", "/map", "/findings", "/edit"):
        assert client.get(f"/engagements/{eid}{tab}").status_code == 200, tab


# --- F05, F16: Nmap runs that tested nothing, or stopped part way ---------------------

NMAP = '<nmaprun><scaninfo type="connect" protocol="tcp" numservices="3" services="1-100,443"/>{hosts}' \
       '<runstats><finished time="1" exit="{exit}"{extra}/><hosts up="{up}" down="{down}" total="{total}"/></runstats></nmaprun>'


def nmap_host(address, *ports, state="up"):
    return (f'<host><status state="{state}"/><address addr="{address}" addrtype="ipv4"/><ports>'
            + "".join(f'<port protocol="tcp" portid="{p}"><state state="open"/><service name="x" method="probed"/></port>'
                      for p in ports) + "</ports></host>")


def nmap_xml(*hosts, up=1, down=0, exit="success", extra=""):
    return NMAP.format(hosts="".join(hosts), up=up, down=down, total=up + down, exit=exit, extra=extra)


def test_nmap_that_scanned_nothing_is_not_a_clean_result(tmp_path):
    (tmp_path / "stdout.log").write_text('[t] Failed to resolve "nope.example.test".\n')
    (tmp_path / "nmap.xml").write_text(nmap_xml(up=0))
    result = nmap.parse(tmp_path, "nope.example.test")
    assert result.status == "empty" and "Failed to resolve" in result.summary
    (tmp_path / "stdout.log").write_text("")
    (tmp_path / "nmap.xml").write_text(nmap_xml(up=0, down=1))
    result = nmap.parse(tmp_path, "192.0.2.1")
    assert result.status == "empty" and "nothing was tested" in result.summary
    (tmp_path / "nmap.xml").write_text(nmap_xml(exit="error", extra=' errormsg="route_dst_netlink"'))
    with pytest.raises(ParseError, match="route_dst_netlink"):
        nmap.parse(tmp_path, "192.0.2.1")


def test_nmap_cut_short_keeps_every_finished_host(tmp_path):
    text = nmap_xml(nmap_host("192.0.2.1", 22), nmap_host("192.0.2.2", 80), nmap_host("192.0.2.3", 443))
    (tmp_path / "nmap.xml").write_text(text[:text.index('addr="192.0.2.3"') + 40])
    result = nmap.parse(tmp_path, "192.0.2.0/24")
    assert result.status == "partial" and result.coverage is None
    assert [s.host for s in result.services] == ["192.0.2.1", "192.0.2.2"]


# --- F06: NetExec verdicts --------------------------------------------------------------

def nxc(tmp_path, module, text, check=""):
    (tmp_path / "command.txt").write_text(f"nxc smb 192.0.2.5 -u '' -p '' {'-M ' + check if check else '--shares --users'}\n")
    (tmp_path / module.stdout_file).write_text(text)
    return module.parse(tmp_path, "192.0.2.5:445")


BANNER = "SMB  192.0.2.5  445  DC01  [*] Windows 10 (name:DC01) (domain:x.test) (signing:True) (SMBv1:False)\n"
LOGIN = "SMB  192.0.2.5  445  DC01  [+] x.test\\: \n"


@pytest.mark.parametrize("check,output,tested", [
    ("coerce_plus", BANNER, False),                                                      # never logged in
    ("coerce_plus", BANNER + "SMB  192.0.2.5  445  DC01  [-] x.test\\: STATUS_ACCESS_DENIED\n", False),
    ("coerce_plus", BANNER + LOGIN + "[10:00:00] ERROR  Error in PetitPotam module: timed out\n", False),
    ("coerce_plus", BANNER + LOGIN, True),
    ("zerologon", BANNER + LOGIN, False),                                                # no verdict
    ("zerologon", BANNER + LOGIN + "ZEROLOGON  192.0.2.5  445  DC01  Attack failed. Target is probably patched.\n", True),
    ("printnightmare", BANNER + LOGIN + "PRINTNIG...  192.0.2.5  445  DC01  [-] Failed to bind: timed out\n", False),
    ("smbghost", BANNER, False),
])
def test_netexec_never_says_not_vulnerable_without_testing(tmp_path, check, output, tested):
    result = nxc(tmp_path, nxc_smb, output, check)
    assert result.status == ("ok" if tested else "empty"), result.summary
    if not tested:
        assert "not tested" in result.summary
        assert not [f for f in result.findings if "not vulnerable" in f.title or "none reported" in f.title]


@pytest.mark.parametrize("module", [nxc_smb, nxc_ftp, nxc_rdp, nxc_winrm])
def test_netexec_setup_messages_and_garbage_are_not_results(tmp_path, module):
    for text in ("[*] First time use detected\n[*] Creating home directory structure\n", "Segmentation fault\n", ""):
        result = nxc(tmp_path, module, text)
        assert result.status == "empty" and not result.findings, text


# --- F07: tools that gave up -----------------------------------------------------------

def test_tools_that_gave_up_are_partial(tmp_path):
    log = tmp_path / "stdout.log"
    log.write_text("[t] [INF] Skipped shop.example.test:443 from target list as found unresponsive 30 times\n")
    assert "shop.example.test:443" in nuclei.partial_reason(tmp_path)
    log.write_text("[t] + ERROR: Error limit (20) reached for host, giving up. Last error: timed out\n")
    assert "gave up" in nikto.partial_reason(tmp_path)
    log.write_text("fine\n")
    assert not nuclei.partial_reason(tmp_path) and not nikto.partial_reason(tmp_path)
    (tmp_path / "nuclei.jsonl").write_text('{"template-id": "a"}\n{"template-id": "b", "inf')
    assert "part way" in nuclei.partial_reason(tmp_path)


def test_testssl_and_feroxbuster_say_when_they_did_not_finish(tmp_path):
    full = json.loads((FIXTURES / "testssl.json").read_text())
    assert _parse_json(testssl, tmp_path, "testssl.json", full).status == "ok"
    assert _parse_json(testssl, tmp_path, "testssl.json", full[:-1]).status == "partial"
    interrupted = full[:-1] + [{**full[-1], "severity": "WARN", "finding": "Scan interrupted"}]
    assert _parse_json(testssl, tmp_path, "testssl.json", interrupted).status == "partial"
    fatal = full[:-1] + [{"id": "scanProblem", "ip": "/", "port": "443", "severity": "FATAL", "finding": "can't connect"}]
    assert _parse_json(testssl, tmp_path, "testssl.json", fatal + full[-1:]).status == "partial"
    lines = (FIXTURES / "ferox.json").read_text().splitlines()
    (tmp_path / "ferox.json").write_text("\n".join(lines[:-1]))
    assert ferox.parse(tmp_path, "https://portal.example.test").status == "partial"


def _parse_json(module, folder, name, data):
    (folder / name).write_text(json.dumps(data))
    return module.parse(folder, "https://portal.example.test")


def test_katana_time_limit(tmp_path):
    shutil.copy(FIXTURES / "katana.jsonl", tmp_path / "katana.jsonl")
    (tmp_path / "command.txt").write_text("katana -u https://a.test -d 3 -rl 50 -ct 10m -duc -j -o katana.jsonl\n")
    for seconds, partial in ((599, False), (601, True)):
        (tmp_path / "versions.txt").write_text(f"katana 1.0\nran for: {seconds} seconds\n")
        assert bool(katana.partial_reason(tmp_path)) == partial


def test_subfinder_with_nothing_found_because_sources_failed(tmp_path):
    (tmp_path / "subdomains.txt").write_text("")
    (tmp_path / "stdout.log").write_text("[t] [WRN] Encountered an error with source crtsh: timed out\n")
    result = subfinder.parse(tmp_path, "example.test")
    assert result.status == "empty" and "crtsh" in result.summary
    (tmp_path / "stdout.log").write_text("[t] [INF] Found 0 subdomains\n")
    assert subfinder.parse(tmp_path, "example.test").status == "ok"
    assert "-silent" not in subfinder.build_command("example.test", subfinder.resolve_options({}), Context())


def test_unrecognised_output_is_not_a_result(tmp_path):
    for module in (smb, dns, ikescan):
        folder = tmp_path / module.id
        folder.mkdir()
        (folder / "command.txt").write_text(module.binary + "\n")
        (folder / module.stdout_file).write_text("Traceback (most recent call last):\nImportError: no module\n")
        assert module.parse(folder, "192.0.2.5:445").status == "empty", module.id


# --- F08: a tool that finished without testing isn't ticked off --------------------------

def test_runs_that_tested_nothing_are_not_ticked(client):
    target = "https://ticks.example.test"
    eid = make_engagement(client, name="Ticks", scope=target)
    with session_scope() as session:
        session.add(Service(engagement_id=eid, job_id=0, host="ticks.example.test", port=443, name="https", tls=True,
                            url=target, method="probed", in_scope=True))
        for module, parsed, expired in (("whatweb", "ok", None), ("nikto", "empty", None), ("katana", "partial", None),
                                        ("nuclei", "failed", None), ("ffuf", "ok", datetime.now())):
            session.add(Job(engagement_id=eid, module=module, target=target, status="finished", parse_status=parsed,
                            session_failed_at=expired, finished_at=datetime.now()))
        session.commit()
    page = client.get(f"/engagements/{eid}").text
    status = lambda m: page.split(f'data-live="status-{m}"', 1)[1].split("</a>", 1)[0]
    assert "✓ run" in status("whatweb")
    for module in ("nikto", "katana", "nuclei", "ffuf"):
        assert "check result" in status(module) and "✓" not in status(module), module
    row = client.get(f"/engagements/{eid}/services").text
    assert "✓ WhatWeb" in row and "! Nikto" in row and "✓ Nikto" not in row and "check 4" in row
    jobs = client.get(f"/engagements/{eid}/jobs").text
    assert jobs.count("status-check") == 4 and jobs.count("status-finished") == 1


# --- F09: ports that have closed ------------------------------------------------------------

def test_only_ports_a_complete_scan_covered_are_marked_gone(client):
    eid = make_engagement(client, name="Closed ports", scope="192.0.2.0/24", kind="infra")
    found = lambda: {(s.host, s.port): s.gone_job for s in session.exec(select(Service).where(Service.engagement_id == eid))}
    with session_scope() as session:
        for host, port in (("192.0.2.1", 22), ("192.0.2.1", 80), ("192.0.2.1", 8080), ("192.0.2.2", 22), ("192.0.2.3", 22)):
            session.add(Service(engagement_id=eid, job_id=1, host=host, port=port, name="ssh", method="probed"))
        job = Job(engagement_id=eid, module="nmap", target="192.0.2.0/24", status="finished", parse_status="ok")
        session.add(job)
        session.commit()
        # 22 and 80 were scanned, 8080 wasn't; .2 was down; only .1's port 22 was found
        JobRunner._mark_gone(session, job, [_service("192.0.2.1", 22)], Coverage({"tcp": [(1, 100)]}, {"192.0.2.2"}))
        assert found() == {("192.0.2.1", 22): None, ("192.0.2.1", 80): job.id, ("192.0.2.1", 8080): None,
                           ("192.0.2.2", 22): None, ("192.0.2.3", 22): job.id}
        gone = job.id
    page = client.get(f"/engagements/{eid}/services").text
    assert "Show 2 no longer open" in page and "192.0.2.3" not in page
    shown = client.get(f"/engagements/{eid}/services?gone=1").text
    assert f"not open in <a href=\"/jobs/{gone}\">" in shown
    assert {h["host"] for h in client.get(f"/engagements/{eid}/map.json").json()["hosts"]} == {"192.0.2.1", "192.0.2.2"}
    assert "192.0.2.3:22" not in client.get(f"/engagements/{eid}").text
    # Found again: it's back
    with session_scope() as session:
        runner._save_services(session, session.get(Job, gone), [_service("192.0.2.3", 22)])
        assert found()[("192.0.2.3", 22)] is None


def _service(host, port):
    from modules.base import ServiceData
    return ServiceData(host, port, "tcp", "ssh", "", "", False, "", "probed")


def test_nmap_reports_what_it_covered(tmp_path):
    parse = lambda text: ((tmp_path / "nmap.xml").write_text(text), nmap.parse(tmp_path, "192.0.2.0/30"))[1].coverage
    cover = parse(nmap_xml(nmap_host("192.0.2.1", 22), nmap_host("192.0.2.2", state="down"), up=1, down=1))
    assert cover.covers("tcp", 50) and cover.covers("tcp", 443) and not cover.covers("tcp", 101) and not cover.covers("udp", 50)
    assert cover.unreachable == {"192.0.2.2"}
    # Some were down and Nmap didn't say which: nothing can be concluded
    assert parse(nmap_xml(nmap_host("192.0.2.1", 22), up=1, down=3)) is None
    silent = nmap_xml(nmap_host("192.0.2.1")).replace('protocol="tcp" numservices', 'protocol="udp" numservices').replace(
        "</ports>", '<extraports state="open|filtered" count="9"/></ports>')
    assert parse(silent) is None


# --- F14, F31: the queue ---------------------------------------------------------------------

def test_jobs_left_in_the_queue_wait_for_you_after_a_restart(client):
    eid = make_engagement(client, name="Old queue", scope="queue.example.test")
    runner.pause()                      # the app's own runner, standing in for the one that stopped
    try:
        with session_scope() as session:
            job = Job(engagement_id=eid, module="nmap", target="queue.example.test", status="queued",
                      command=json.dumps(["nmap", "-oX", "nmap.xml", "queue.example.test"]), options="{}")
            session.add(job)
            session.commit()
            old = job.id
        restarted = JobRunner()
        restarted.start()
        assert restarted.held_jobs() == [old] and restarted._try_start_jobs() == 0
        assert restarted.release_held() == 1 and restarted._try_start_jobs() == 1
        assert wait_for(client, old) == "finished"
    finally:
        runner.resume()


def test_the_banner_offers_to_run_or_remove_them(client):
    eid = make_engagement(client, name="Banner", scope="banner.example.test")
    runner.pause()
    try:
        with session_scope() as session:
            job = Job(engagement_id=eid, module="nmap", target="banner.example.test", status="queued")
            session.add(job)
            session.commit()
            job_id = job.id
        runner._held = {job_id}
    finally:
        runner.resume()
    page = client.get("/").text
    assert "1 job was still waiting when RunBook last stopped." in page and 'data-queue="resume"' in page
    time.sleep(0.6)
    assert 'data-status="queued"' in client.get(f"/jobs/{job_id}").text
    assert client.post("/queue/clear").json() == {"cleared": 1}
    assert "still waiting" not in client.get("/").text and 'data-status="stopped"' in client.get(f"/jobs/{job_id}").text


def test_nothing_overtakes_a_waiting_sweep(client):
    from app.core import SWEEP_TARGET
    eid = make_engagement(client, name="Sweep order", scope="192.0.2.0/24", kind="infra")
    runner.pause()
    try:
        with session_scope() as session:
            sweep = Job(engagement_id=eid, module="nuclei-network", target=SWEEP_TARGET, status="queued")
            later = Job(engagement_id=eid, module="nmap", target="192.0.2.9", status="queued")
            session.add(sweep)
            session.commit()
            session.add(later)
            session.commit()
            assert JobRunner()._claim_next({"192.0.2.1"}, True, False) is None       # another job is still running
            sweep.status = later.status = "stopped"
            session.add_all([sweep, later])
            session.commit()
    finally:
        runner.resume()


# --- F27: very long lines ---------------------------------------------------------------------

def test_one_huge_line_is_handled_quickly_and_hides_secrets():
    secret = "S3CR3T-" * 8
    splitter = LineSplitter([(secret, "«Cookie»")])
    data = (b"x" * 65530 + secret.encode()) * 128          # 8 MB, with the secret across every read
    began = time.monotonic()
    lines = [line for i in range(0, len(data), 4096) for line in splitter.feed(data[i:i + 4096])] + splitter.finish()
    assert time.monotonic() - began < 5
    text = "".join(lines)
    assert "S3CR3T" not in text and text.count("«Cookie»") == 128 and max(map(len, lines)) <= 65536


def test_line_endings_split_across_reads():
    splitter = LineSplitter([])
    lines = [line for part in (b"one\r", b"\ntwo\r\nthr", "ée\n".encode()[:2], "ée\n".encode()[2:], b"end") for line in splitter.feed(part)]
    assert [line for line in lines + splitter.finish() if line] == ["one", "two", "thrée", "end"]


# --- F17, F18: issue numbers, triage and retesting ------------------------------------------------

OLD = {"module": "nikto", "target": "https://n.example.test", "severity": "unrated"}


def test_issue_numbers_never_change_and_new_findings_inherit(client):
    eid = make_engagement(client, name="Numbers", scope="n.example.test")
    add_findings(eid, 1, {**OLD, "title": "Beta"}, {**OLD, "title": "Gamma", "severity": "low"})
    before = {i["title"]: n for n, i in issues(client, eid).items()}
    assert sorted(before.values()) == ["RB-001", "RB-002"]
    first = issues(client, eid)[before["Beta"]]["findings"][0]["finding_id"]
    client.post(f"/findings/{first}", data={"triage": "confirmed", "severity": "medium", "notes": "Checked by hand"})
    # A critical one sorts first, and a re-run finds Beta again
    add_findings(eid, 2, {**OLD, "title": "Alpha", "severity": "critical"}, {**OLD, "title": "Beta"})
    after = issues(client, eid)
    assert {i["title"]: n for n, i in after.items()} == {**before, "Alpha": "RB-003"}
    beta = after[before["Beta"]]
    assert (beta["triage"], beta["severity"], beta["notes"], len(beta["findings"])) == ("confirmed", "medium", "Checked by hand", 2)
    assert "kept your triage: " + before["Beta"] in client.get(f"/engagements/{eid}/activity").text
    # A number isn't reused when its findings go
    with session_scope() as session:
        for f in session.exec(select(Finding).where(Finding.engagement_id == eid, Finding.title == "Alpha")):
            session.delete(f)
        session.commit()
    add_findings(eid, 3, {**OLD, "title": "Delta"})
    assert {i["title"]: n for n, i in issues(client, eid).items()}["Delta"] == "RB-004"
    assert ">RB-004</strong>" in client.get(f"/engagements/{eid}/findings", params={"sev": ALL}).text
    assert "Delta" in client.get(f"/engagements/{eid}/findings", params={"sev": ALL, "q": "rb-004"}).text


def test_findings_from_an_older_runbook_get_numbers(client):
    eid = make_engagement(client, name="Older findings", scope="n.example.test")
    with session_scope() as session:
        session.add_all([Finding(engagement_id=eid, job_id=1, **{**OLD, "title": t, "severity": s})
                         for t, s in (("Low one", "low"), ("High one", "high"))])
        session.commit()
    assert [(n, i["title"]) for n, i in issues(client, eid).items()] == [("RB-001", "High one"), ("RB-002", "Low one")]


def test_retesting(client):
    eid = make_engagement(client, name="Retest", scope="n.example.test")
    ids = add_findings(eid, 1, {**OLD, "title": "Kept"}, {**OLD, "title": "Gone"})
    assert client.post(f"/engagements/{eid}/findings/bulk", data={"ids": ",".join(map(str, ids)), "retest": "fixed"}).status_code == 200
    page = client.get(f"/engagements/{eid}/findings", params={"sev": ALL, "retest": "fixed"}).text
    assert "Showing 2 of 2" in page
    add_findings(eid, 2, {**OLD, "title": "Kept"})
    states = {i["title"]: i["retest"] for i in issues(client, eid).values()}
    assert states == {"Kept": "present", "Gone": "fixed"}
    assert "now marked still present" in client.get(f"/engagements/{eid}/activity").text
    assert "- **Retest:** Fixed" in client.get(f"/engagements/{eid}/findings.md").text
    assert client.post(f"/findings/{ids[0]}", data={"retest": "maybe"}).status_code == 400


# --- F19, F20: what counts as the same issue --------------------------------------------------------

def F(module, title, target="192.0.2.5", detail="", **extra):
    return Finding(engagement_id=0, job_id=1, module=module, title=title, target=target, detail=detail, **extra)


def test_other_git_templates_and_listings_stay_separate():
    key = lambda template, at="https://a.test/": (issue_key(F("nuclei", "x", detail=f"Template: {template}\nMatched at: {at}"))
                                                  or ("",))[0]
    assert key("git-config") == key("git-logs-exposure") == key("exposed-git") == "exposed-git"
    for other in ("git-credentials-disclosure", "git-web-interface", "git-mailmap"):
        assert key(other) == "", other
    assert issue_key(F("ffuf", "Potentially sensitive path: /.gitignore"))[0] == "sensitive-path:/.gitignore"
    assert key("directory-listing", "https://a.test/backup/") == "directory-listing:/backup/"
    assert issue_key(F("nikto", "/icons/: Directory indexing found."))[0] == "directory-listing:/icons/"


def test_the_same_service_issue_from_different_tools_merges():
    named = "files.example.test (192.0.2.5)"
    merged = merge_findings([
        F("nmap", "Anonymous FTP login allowed (21/tcp)", named),
        F("netexec-ftp", "Anonymous FTP login allowed", "192.0.2.5:21"),
        F("ftp", "Anonymous FTP login allowed (no directory listing)", "files.example.test:21"),
        F("nmap", "SMB signing not required", named), F("netexec", "SMB signing not required", "192.0.2.5:445"),
        F("netexec", "Null session authentication accepted", "192.0.2.5:445"), F("smb", "SMB null session allowed", "192.0.2.5:139"),
        F("netexec", "SMB signing not required", "192.0.2.6:445"),                         # another host
        F("shcheck", "Missing security header: X-Frame-Options", "https://files.example.test"),
        F("shcheck", "Missing security header: X-Frame-Options", "https://192.0.2.5"),      # may be another site
        F("nmap", "Nmap host scripts: x", named, "clock 2026-12-01T10:00:00"), F("nmap", "Nmap host scripts: x", named, "clock 2026-12-02T11:30:00"),
    ])
    assert [len(i.findings) for i in merged] == [3, 2, 2, 1, 1, 1, 2]


def test_group_by_issue(client):
    eid = make_engagement(client, name="By issue", scope="192.0.2.0/24", kind="infra")
    add_findings(eid, 1, *[{"module": "netexec", "title": "SMB signing not required", "target": f"192.0.2.{n}:445",
                            "severity": "medium", "detail": "x | y"} for n in (5, 6, 7)])
    page = client.get(f"/engagements/{eid}/findings", params={"group": "issue"}).text
    assert "<strong>SMB signing not required</strong>" in page and "3 places" in page and page.count('<tr id="issue-') == 3
    md = client.get(f"/engagements/{eid}/findings.md?by=issue").text
    assert md.count("### ") == 1 and "Affects 3 places." in md and "| RB-003 | `192.0.2.7:445` |" in md


# --- F28, F34: NetExec's own folder and options --------------------------------------------------------

def test_netexec_keeps_client_data_in_the_job_folder(tmp_path):
    env = nxc_rdp.environment(tmp_path)
    home = Path(env["NXC_PATH"])
    assert home.parent == tmp_path
    (home / "screenshots").mkdir(parents=True)
    (home / "workspaces").mkdir()
    (home / "workspaces" / "smb.db").write_text("hosts")
    (home / "screenshots" / "DC01_192.0.2.5.png").write_bytes(b"png")
    nxc_rdp.tidy(tmp_path)
    assert not home.exists() and (tmp_path / _netexec.SHOTS / "DC01_192.0.2.5.png").exists()


def test_job_environment_reaches_the_tool(client, monkeypatch):
    seen = {}
    real = subprocess.Popen

    def record(cmd, **kwargs):
        if cmd[0] == "nxc" and kwargs.get("start_new_session"):
            seen.update(kwargs["env"])
        return real(cmd, **kwargs)

    monkeypatch.setattr("app.jobs.subprocess.Popen", record)
    eid = make_engagement(client, name="NetExec home", scope="192.0.2.77", kind="infra")
    with session_scope() as session:
        session.add(Service(engagement_id=eid, job_id=0, host="192.0.2.77", port=445, name="microsoft-ds", method="probed"))
        session.commit()
    job = client.post(f"/engagements/{eid}/modules/netexec/run", data={"target": "192.0.2.77:445"}).json()["job_id"]
    wait_for(client, job)
    with session_scope() as session:
        assert seen["NXC_PATH"].startswith(session.get(Job, job).folder)


def test_netexec_uses_each_protocols_own_timeout():
    for module, flag in ((nxc_smb, "--smb-timeout"), (nxc_rdp, "--rdp-timeout"), (nxc_winrm, "--http-timeout"), (nxc_ftp, "")):
        cmd = module.build_command("192.0.2.5:445", module.resolve_options({}), Context())
        assert "--timeout" not in cmd and (not flag or flag in cmd), module.id


def test_tool_check_flags_deprecated_options():
    from app.toolcheck import flag_deprecated
    text = "  -t THREADS            threads\n  --timeout TIMEOUT     [DEPRECATED] no longer used,\n                        replaced\n  --port PORT  port\n"
    assert flag_deprecated("--timeout", text) and not flag_deprecated("--port", text) and not flag_deprecated("-t", text)


# --- F29: large engagements ------------------------------------------------------------------------------

def test_findings_are_paged_and_a_change_is_cheap(client):
    eid = make_engagement(client, name="Many", scope="192.0.2.0/24", kind="infra")
    add_findings(eid, 1, *[{"module": "nikto", "title": f"Item {n}", "target": f"192.0.2.{n % 20 + 1}:80", "severity": "low",
                            "detail": "d" * 500} for n in range(240)])
    url = f"/engagements/{eid}/findings"
    pages = [client.get(url, params={"page": n}).text for n in (1, 2, 3)]
    assert [p.count('<tr id="issue-') for p in pages] == [100, 100, 40]
    assert len({i for p in pages for i in re.findall(r'<tr id="issue-(\d+)', p)}) == 240
    assert "Showing 240 of 240 issues, 1 to 100 on this page" in pages[0] and "page=2" in pages[0]
    counts = client.get(url + "/counts")
    assert len(counts.content) < 10_000 and counts.json()["chips"]["low"] == 240
    assert counts.json()["groups"]["192.0.2.1"] == [["low", 12]]


# --- F32, F33, F36 ------------------------------------------------------------------------------------------

def test_csv_cells_are_never_formulas():
    for cell in ("=1+1", "+1", "-1", "@x", "\t=1", "\r=1", "\n=1", "  =1", " \t@x"):
        assert _csv([[cell]]).lstrip('"').startswith("'"), repr(cell)
    assert _csv([["plain", "a=b", "", 5]]) == "plain,a=b,,5\r\n"


def test_the_copy_before_a_migration_has_everything(client, tmp_path):
    """Writes sit in the write-ahead log until SQLite folds them in; an open reader stops that."""
    reader = sqlite3.connect(settings.database)
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM engagement").fetchone()
    try:
        eid = make_engagement(client, name="In the log", scope="wal.example.test")
        db.copy_database(tmp_path / "copy.db")
        copy = sqlite3.connect(tmp_path / "copy.db")
        assert copy.execute("SELECT name FROM engagement WHERE id = ?", (eid,)).fetchone() == ("In the log",)
        copy.close()
        assert (tmp_path / "copy.db").stat().st_mode & 0o077 == 0
    finally:
        reader.close()


# These depend on what's in the engagement (a proxy, a crawl or services), so can build the same command without it.
DEPENDS = {("httpx", "inputs"), ("webcheck", "pages"), ("ffuf", "proxy_mode")}


def test_no_two_choices_of_an_option_run_the_same_command(client):
    for module in all_modules():
        domains = ["example.test"]
        base = module.resolve_options({}, allow_missing=True, domains=domains)
        target = {"url": "https://a.example.test", "host": "a.example.test"}.get(module.target_type, "a.example.test:443")
        for option in module.options_for(domains):
            if (module.id, option.name) in DEPENDS:
                continue
            commands = [tuple(module.build_command(target, {**base, option.name: c.value}, Context())) for c in option.choices]
            assert len(set(commands)) == len(commands), f"{module.id}: {option.name}"


# --- The real Nmap, where it's installed ---------------------------------------------------------------------

REAL_NMAP = next((p for p in ("/usr/bin/nmap", "/usr/local/bin/nmap") if os.path.exists(p)), "")


@pytest.mark.skipif(not REAL_NMAP, reason="Nmap isn't installed")
def test_real_nmap_against_this_machine(tmp_path):
    import socket
    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]
    try:
        scan = lambda ports, target: subprocess.run([REAL_NMAP, "-sT", "-Pn", "-v", "--open", "-p", ports, "-oX", "nmap.xml",
                                                     "-oN", "nmap.txt", target], cwd=tmp_path, capture_output=True, text=True)
        scan(str(port), "127.0.0.1")
        result = nmap.parse(tmp_path, "127.0.0.1")
        assert result.status == "ok" and [s.port for s in result.services] == [port]
        assert result.coverage.covers("tcp", port) and not result.coverage.unreachable
    finally:
        server.close()
    out = scan(str(port), "no-such-host.invalid")
    (tmp_path / "stdout.log").write_text(out.stdout + out.stderr)
    result = nmap.parse(tmp_path, "no-such-host.invalid")
    assert result.status == "empty" and "Failed to resolve" in result.summary


# --- Redis and Memcached: a password prompt is a result, silence isn't ---------------------------------------

# (module, what RunBook's own script printed, the finding it makes: None means nothing was checked)
REPLIES = [
    (redis, "reply: -NOAUTH Authentication required.", ("info", "Redis: password required")),
    (redis, "reply: -DENIED Redis is running in protected mode", ("info", "Redis: remote clients refused")),
    (redis, "reply: $587", ("high", "Redis: unauthenticated access")),
    (redis, "reply: HTTP/1.1 400 Bad Request", None),
    (redis, "no reply: TIMEOUT", None),
    (redis, "", None),
    (memcached, "reply: CLIENT_ERROR unauthenticated", ("info", "Memcached: authentication required")),
    (memcached, "reply: binary status 32", ("info", "Memcached: authentication required")),
    (memcached, "reply: STAT pid 1", ("high", "Memcached: unauthenticated access")),
    (memcached, "reply: binary status 0", ("high", "Memcached: unauthenticated access")),
    (memcached, "reply: -ERR unknown command", None),
    (memcached, "no reply: TIMEOUT", None),
    (memcached, "", None),
]


@pytest.mark.parametrize("module, reply, expected", REPLIES)
def test_silence_is_not_read_as_a_password_prompt(tmp_path, module, reply, expected):
    script = f'<script id="runbook-{module.id}-auth" output="{reply}"/>' if reply else ""
    port = f'<port protocol="tcp" portid="21"><state state="open"/>{script}</port>'
    (tmp_path / f"{module.id}.xml").write_text(nmap_xml(f"<host><ports>{port}</ports></host>"))
    result = module.parse(tmp_path, "192.0.2.120:21")
    if expected:
        assert result.status == "ok" and [(f.severity, f.title) for f in result.findings] == [expected]
    else:
        assert result.status == "empty" and result.findings == []
        assert result.summary.startswith("Not checked:") and reply in result.summary


class Answers:
    """A server on this machine that answers each request with what `reply` returns for it, or not at all."""

    def __init__(self, reply):
        self.reply, self.held = reply, []
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                conn = self.server.accept()[0]
            except OSError:
                return
            self.held.append(conn)
            threading.Thread(target=self.answer, args=(conn,), daemon=True).start()

    def answer(self, conn):
        try:
            while data := conn.recv(1024):
                if reply := self.reply(data):
                    conn.sendall(reply)
        except OSError:
            pass

    def close(self):
        for conn in [*self.held, self.server]:
            conn.close()


def sasl(request: bytes) -> bytes | None:
    """Memcached with SASL on: nothing for the text protocol, "auth failure" for the binary one."""
    return b"\x81\x10\0\0\0\0\0\x20" + b"\0" * 16 if request[:1] == b"\x80" else None


@pytest.mark.skipif(not REAL_NMAP, reason="Nmap isn't installed")
def test_real_nmap_tells_a_password_prompt_from_silence(tmp_path):
    cases = [
        (redis, lambda _: b"-NOAUTH Authentication required.\r\n", "password required"),
        (redis, lambda _: None, "no reply"),
        (memcached, lambda _: b"CLIENT_ERROR unauthenticated\r\n", "authentication required"),
        (memcached, sasl, "authentication required"),
        (memcached, lambda _: None, "no reply"),
    ]
    running = []
    try:
        for n, (module, reply, expected) in enumerate(cases):
            server, folder = Answers(reply), tmp_path / str(n)
            folder.mkdir()
            target = f"127.0.0.1:{server.port}"
            command = module.build_command(target, module.resolve_options({"timing": "T3"}), Context())
            proc = subprocess.Popen([REAL_NMAP, *command[1:]], cwd=folder, stdout=subprocess.DEVNULL)
            running.append((module, server, folder, target, proc, expected))
        for module, server, folder, target, proc, expected in running:
            assert proc.wait(timeout=120) == 0
            result = module.parse(folder, target)
            assert expected in result.summary, (module.id, expected, result.summary)
            assert result.status == ("empty" if expected == "no reply" else "ok"), result.summary
    finally:
        for _, server, *_, proc, _ in running:
            proc.kill()
            server.close()
