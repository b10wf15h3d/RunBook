"""Running jobs follow scope changes and end dates, Stop ends everything a tool started, results are saved
together or not at all, overlapping targets take turns, and a full disk is reported in plain words."""
import errno
import os
import signal
import sqlite3
import subprocess
import time
from datetime import timedelta

import pytest
from sqlalchemy.exc import OperationalError
from sqlmodel import select

from app import issues
from app.db import session_scope
from app.jobs import DISK_FULL, JobRunner, runner
from app.models import Activity, Engagement, Finding, Job, Service
from tests.test_app import TODAY, client, make_engagement, wait_for  # noqa: F401


@pytest.fixture
def idle(client, monkeypatch):
    """Nothing left running or queued from other tests, and nothing left behind by this one."""
    def drain():
        client.post("/stop-all")
        end = time.time() + 20
        while runner.running_jobs() and time.time() < end:
            time.sleep(0.05)
    drain()
    monkeypatch.setattr("app.config.settings.max_concurrent_jobs", 3)
    yield
    drain()


@pytest.fixture
def slow_tool(monkeypatch):
    monkeypatch.setenv("FAKE_DELAY", "0.5")
    monkeypatch.setenv("FAKE_LINES", "40")


def run(client, eid, target, module="nmap"):
    return client.post(f"/engagements/{eid}/modules/{module}/run", data={"target": target}).json()["job_id"]


def job_row(job_id):
    with session_scope() as session:
        return session.get(Job, job_id)


def until(condition, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        if condition():
            return True
        time.sleep(0.05)
    return False


def save(client, eid, scope, start=None, end=None):
    res = client.post(f"/engagements/{eid}", follow_redirects=False, data={
        "name": "Changing", "client": "ACME", "kind": "web", "scope": scope,
        "start_date": (start or TODAY - timedelta(days=1)).isoformat(),
        "end_date": (end or TODAY + timedelta(days=3)).isoformat()})
    assert res.status_code == 303, res.text


# --- scope and dates while a job runs -------------------------------------------------

def test_removing_a_target_from_scope_stops_its_running_job(client, idle, slow_tool):
    eid = make_engagement(client, name="Changing", scope="192.0.2.31\n192.0.2.32")
    gone, kept = run(client, eid, "192.0.2.31"), run(client, eid, "192.0.2.32")
    assert until(lambda: {gone, kept} <= set(runner.running_jobs()))
    save(client, eid, "192.0.2.32")
    assert wait_for(client, gone) == "stopped"
    assert "Stopped by RunBook. Not in scope: 192.0.2.31" in job_row(gone).summary
    assert job_row(kept).status == "running", "a job that is still in scope carries on"
    with session_scope() as session:
        log = session.exec(select(Activity).where(Activity.engagement_id == eid,
                                                  Activity.action == "job stopped")).all()
    assert any(f"Job #{gone}" in entry.detail and "Not in scope" in entry.detail for entry in log)


def test_ending_the_engagement_stops_its_running_job(client, idle, slow_tool):
    eid = make_engagement(client, name="Changing", scope="192.0.2.33")
    job = run(client, eid, "192.0.2.33")
    assert until(lambda: job in runner.running_jobs())
    save(client, eid, "192.0.2.33", start=TODAY - timedelta(days=5), end=TODAY - timedelta(days=1))
    assert wait_for(client, job) == "stopped"
    assert "Engagement ended" in job_row(job).summary


def test_a_job_does_not_run_on_past_the_end_date(client, idle, slow_tool, monkeypatch):
    """No one saves anything: the date just passes while the job runs."""
    monkeypatch.setattr("app.jobs.SCOPE_CHECK_SECONDS", 0)
    eid = make_engagement(client, name="Changing", scope="192.0.2.34")
    job = run(client, eid, "192.0.2.34")
    assert until(lambda: job in runner.running_jobs())
    with session_scope() as session:
        engagement = session.get(Engagement, eid)
        engagement.start_date, engagement.end_date = TODAY - timedelta(days=5), TODAY - timedelta(days=1)
        session.add(engagement)
        session.commit()
    runner.kick()
    assert wait_for(client, job) == "stopped"
    assert "Engagement ended" in job_row(job).summary


# --- Stop ends everything the tool started -------------------------------------------

def _alive(pid):
    try:
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def _stubborn_tool(tmp_path):
    """A tool that starts a child which ignores SIGTERM and SIGHUP, and notes the child's PID."""
    pidfile = tmp_path / "child.pid"
    tool = tmp_path / "nmap"
    tool.write_text("#!/bin/sh\n"
                    'case "$*" in *--version*|-h|--help) exit 0;; esac\n'
                    f"sh -c 'trap \"\" TERM HUP; echo $$ > {pidfile}; while :; do sleep 0.1; done' "
                    ">/dev/null 2>&1 &\n"
                    "exec sleep 60\n")
    tool.chmod(0o755)
    return pidfile


def test_stop_kills_a_child_that_ignores_sigterm(client, idle, tmp_path, monkeypatch):
    monkeypatch.setattr("app.jobs.TERM_GRACE", 0.5)
    pidfile = _stubborn_tool(tmp_path)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    eid = make_engagement(client, name="Stubborn", scope="192.0.2.35")
    job = run(client, eid, "192.0.2.35")
    assert until(lambda: pidfile.exists() and pidfile.read_text().strip())
    child = int(pidfile.read_text())
    try:
        assert client.post(f"/jobs/{job}/stop").json()["stopped"]
        assert wait_for(client, job) == "stopped"
        assert until(lambda: not _alive(child), 3), "the child outlived Stop"
    finally:
        if _alive(child):
            os.kill(child, signal.SIGKILL)


def test_shutdown_waits_for_stubborn_children(tmp_path, monkeypatch):
    monkeypatch.setattr("app.jobs.TERM_GRACE", 0.5)
    pidfile = _stubborn_tool(tmp_path)
    proc = subprocess.Popen([str(tmp_path / "nmap")], start_new_session=True)
    assert until(lambda: pidfile.exists() and pidfile.read_text().strip())
    child = int(pidfile.read_text())
    own = JobRunner()
    own._running[1] = proc
    began = time.monotonic()
    own.shutdown()
    assert time.monotonic() - began >= 0.5, "shutdown returned before the SIGKILL was due"
    assert until(lambda: not _alive(child), 1), "the child outlived shutdown"


# --- results are saved together or not at all ----------------------------------------

def _locked():
    return OperationalError("INSERT", {}, sqlite3.OperationalError("database is locked"))


def _results(job_id):
    with session_scope() as session:
        return (session.exec(select(Finding).where(Finding.job_id == job_id)).all(),
                session.exec(select(Service).where(Service.job_id == job_id)).all())


def test_results_that_cannot_be_saved_fail_the_job(client, idle, monkeypatch):
    monkeypatch.setattr("app.jobs.SAVE_ATTEMPTS", 2)

    def locked(*args, **kwargs):
        raise _locked()
    monkeypatch.setattr("app.issues.attach", locked)
    eid = make_engagement(client, name="Locked", scope="192.0.2.36")
    job = run(client, eid, "192.0.2.36")
    assert wait_for(client, job) == "failed"
    row = job_row(job)
    assert "couldn't be saved" in row.error and "Run it again" in row.error
    assert row.parse_status == "", "a job whose results were lost must not look parsed or clean"
    assert _results(job) == ([], []), "nothing half saved"


def test_a_briefly_locked_database_is_tried_again(client, idle, monkeypatch):
    real, calls = issues.attach, []

    def once(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise _locked()
        return real(*args, **kwargs)
    monkeypatch.setattr("app.issues.attach", once)
    eid = make_engagement(client, name="Briefly locked", scope="192.0.2.37")
    job = run(client, eid, "192.0.2.37")
    assert wait_for(client, job) == "finished"
    findings, services = _results(job)
    assert findings and services
    assert all(f.issue_number for f in findings)
    assert len({(f.title, f.detail, f.target) for f in findings}) == len(findings), "saved once"


# --- overlapping targets take turns ---------------------------------------------------

def _peak(seconds=2.0):
    peak, end = 0, time.time() + seconds
    while time.time() < end:
        peak = max(peak, len(runner.running_jobs()))
        time.sleep(0.05)
    return peak


def test_a_network_and_an_address_inside_it_take_turns(client, idle, slow_tool):
    eid = make_engagement(client, name="Overlap", scope="192.0.2.64/28\n192.0.2.70")
    run(client, eid, "192.0.2.64/28")
    run(client, eid, "192.0.2.70")
    assert _peak() == 1


def test_a_name_and_its_address_take_turns(client, idle, slow_tool, monkeypatch):
    monkeypatch.setattr("app.jobs.lookup", lambda name: ("192.0.2.90",) if name.endswith(".overlap.test") else ())
    runner._addresses.clear()
    eid = make_engagement(client, name="Aliases", scope="a.overlap.test\nb.overlap.test\n192.0.2.90")
    for target in ("a.overlap.test", "192.0.2.90", "b.overlap.test"):
        run(client, eid, target)
    assert _peak() == 1


def test_a_later_job_does_not_jump_a_waiting_network(client, idle, slow_tool):
    eid = make_engagement(client, name="Order", scope="192.0.2.96/28\n192.0.2.100\n192.0.2.101")
    first = run(client, eid, "192.0.2.100")
    assert until(lambda: first in runner.running_jobs())
    run(client, eid, "192.0.2.96/28")
    run(client, eid, "192.0.2.101")
    assert _peak() == 1, "the single address would otherwise keep the network waiting for ever"


# --- a full disk ----------------------------------------------------------------------

def test_a_full_disk_is_reported_in_plain_words(client, idle, monkeypatch):
    def full(*args, **kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(JobRunner, "_read_output", full)
    eid = make_engagement(client, name="Full disk", scope="192.0.2.38")
    job = run(client, eid, "192.0.2.38")
    assert wait_for(client, job) == "failed"
    assert job_row(job).error == DISK_FULL
