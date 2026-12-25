"""Bounded parallelism: the dispatcher runs up to max_concurrent_jobs at once, never two on one host,
and a sweep on its own. Timing-based integration tests use a slowed fake tool and assert invariants
(never more than the cap or the host count; the parallel case actually reaches two)."""
import time

import pytest

from app.config import settings
from app.db import CONCURRENCY_KEY, session_scope
from app.jobs import EXCLUSIVE_HOST, runner
from app.models import AppSetting
from tests.test_app import client, make_engagement, wait_for  # noqa: F401


@pytest.fixture(autouse=True)
def _isolate_concurrency():
    """The whole suite shares one `settings` object and one database, and a TestClient startup reloads
    the persisted concurrency override. Restore both after each test so nothing bleeds across tests."""
    original = settings.max_concurrent_jobs
    yield
    settings.max_concurrent_jobs = original
    try:   # the table only exists once a TestClient has run init_db(); some unit tests never do
        with session_scope() as s:
            row = s.get(AppSetting, CONCURRENCY_KEY)
            if row:
                s.delete(row)
                s.commit()
    except Exception:
        pass


class _Job:
    def __init__(self, module, target):
        self.module, self.target = module, target


def test_host_key_rules():
    # A sweep (by module flag or by the all-services target) takes the box exclusively.
    assert runner._host_key(_Job("nuclei-network", "127.0.0.1:443")) == EXCLUSIVE_HOST
    assert runner._host_key(_Job("nmap", "all-services")) == EXCLUSIVE_HOST
    # Everything else is keyed by host, so a service and a URL on the same host share a key.
    assert runner._host_key(_Job("nmap", "203.0.113.5")) == "203.0.113.5"
    assert runner._host_key(_Job("memcached", "203.0.113.5:11211")) == "203.0.113.5"
    assert runner._host_key(_Job("whatweb", "https://Example.COM/app")) == "example.com"


def _poll_running(client, eid, seconds=4.0):
    """The largest number of jobs seen running at once, the running ids at the end, and the detail of
    the running set when the peak was reached (for diagnosing a violation)."""
    peak, end = 0, time.time() + seconds
    last, peak_detail = [], []
    while time.time() < end:
        last = client.get(f"/engagements/{eid}/status").json()["running"]
        if len(last) > peak:
            peak, peak_detail = len(last), [(j["module_id"], j["target"]) for j in last]
        time.sleep(0.1)
    return peak, [j["id"] for j in last], peak_detail


@pytest.fixture
def slow_tool(monkeypatch):
    monkeypatch.setenv("FAKE_DELAY", "0.4")
    monkeypatch.setenv("FAKE_LINES", "30")


@pytest.fixture
def idle_runner(client):
    """Drain any jobs left over from earlier tests (the whole suite shares one database and one runner),
    so these timing checks start from a clean slate."""
    client.post("/stop-all")
    end = time.time() + 15
    while runner.running_jobs() and time.time() < end:
        time.sleep(0.1)
    yield


def _run(client, eid, module, target):
    return client.post(f"/engagements/{eid}/modules/{module}/run", data={"target": target}).json()


def test_default_is_three():
    assert settings.max_concurrent_jobs == 3


def test_cap_of_one_serialises(client, slow_tool, idle_runner, monkeypatch):
    monkeypatch.setattr("app.config.settings.max_concurrent_jobs", 1)
    eid = make_engagement(client, name="Serial", scope="127.0.0.1\n127.0.0.2")
    a = _run(client, eid, "nmap", "127.0.0.1")
    b = _run(client, eid, "nmap", "127.0.0.2")
    try:
        peak, _, detail = _poll_running(client, eid, 2.5)
        assert peak == 1, f"cap=1 must serialise even across hosts; saw {detail}"
        status = client.get(f"/engagements/{eid}/status").json()
        assert len(status["queued"]) == 1
    finally:
        client.post("/stop-all")
        wait_for(client, a["job_id"]); wait_for(client, b["job_id"])


def test_parallel_across_different_hosts(client, slow_tool, idle_runner, monkeypatch):
    monkeypatch.setattr("app.config.settings.max_concurrent_jobs", 2)
    eid = make_engagement(client, name="Parallel", scope="127.0.0.1\n127.0.0.2")
    a = _run(client, eid, "nmap", "127.0.0.1")
    b = _run(client, eid, "nmap", "127.0.0.2")
    try:
        peak, _, detail = _poll_running(client, eid, 4.0)
        assert peak == 2, f"two hosts should run together; saw {detail}"
    finally:
        client.post("/stop-all")
        wait_for(client, a["job_id"]); wait_for(client, b["job_id"])


def test_never_two_jobs_on_the_same_host(client, slow_tool, idle_runner, monkeypatch):
    monkeypatch.setattr("app.config.settings.max_concurrent_jobs", 3)
    # A host unique to this test, so the global one-per-host rule can't be perturbed by other tests'
    # jobs that share the common portal.example.test name.
    host = "oneperhost.example.test"
    eid = make_engagement(client, name="One per host", scope=f"https://{host}")
    a = _run(client, eid, "whatweb", f"https://{host}")
    b = _run(client, eid, "nikto", f"https://{host}")
    try:
        peak, _, detail = _poll_running(client, eid, 3.0)
        assert peak == 1, f"same host must never run two at once; saw {detail}"
        assert len(client.get(f"/engagements/{eid}/status").json()["queued"]) == 1
    finally:
        client.post("/stop-all")
        wait_for(client, a["job_id"]); wait_for(client, b["job_id"])


# --- the live concurrency control (/settings/concurrency) ---------------------------

def test_concurrency_endpoint_sets_value_live(client):
    assert client.post("/settings/concurrency", data={"value": "5"}).json()["value"] == 5
    assert settings.max_concurrent_jobs == 5                       # the dispatcher reads this live
    with session_scope() as s:                                    # and it's persisted
        assert s.get(AppSetting, CONCURRENCY_KEY).value == "5"


def test_concurrency_endpoint_clamps(client):
    assert client.post("/settings/concurrency", data={"value": "999"}).json()["value"] == 20
    assert client.post("/settings/concurrency", data={"value": "0"}).json()["value"] == 1


def test_concurrency_override_is_loaded_on_start(client):
    from app.db import load_runtime_settings
    client.post("/settings/concurrency", data={"value": "6"})
    settings.max_concurrent_jobs = 3        # pretend a fresh boot read config's default
    load_runtime_settings()                 # startup should re-apply the saved override
    assert settings.max_concurrent_jobs == 6


def test_live_change_lets_queued_jobs_start(client, slow_tool, idle_runner, monkeypatch):
    """Raising the limit mid-run starts a queued job on another host without a restart."""
    monkeypatch.setattr("app.config.settings.max_concurrent_jobs", 1)
    eid = make_engagement(client, name="Live raise", scope="127.0.0.1\n127.0.0.2")
    a = _run(client, eid, "nmap", "127.0.0.1")
    b = _run(client, eid, "nmap", "127.0.0.2")
    try:
        # At cap=1 only one runs; raising the cap should let the second start.
        client.post("/settings/concurrency", data={"value": "2"})
        peak, _, detail = _poll_running(client, eid, 4.0)
        assert peak == 2, f"raising the cap should start the queued job; saw {detail}"
    finally:
        client.post("/stop-all")
        wait_for(client, a["job_id"]); wait_for(client, b["job_id"])
