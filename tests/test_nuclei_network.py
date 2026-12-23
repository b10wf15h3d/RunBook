"""Nuclei (network): one sweep of every non-web service Nmap identified, at the top of the Infrastructure group.

Discovery uses tests/fixtures/nmap_infra.xml: identified SSH on 2222 and 2223 and SMTP on 2525, 2526
and 2587, plus 2465 that Nmap only named from the port number (not offered)."""
import os
import re

import pytest
from fastapi.testclient import TestClient
from sqlmodel import select

from app.core import SWEEP_TARGET, queued_job_check, sweep_command_members
from app.db import session_scope
from app.main import app
from app.models import Engagement, Finding, Job, ScopeEntry, Service
from app.registry import get_module
from test_app import make_engagement, wait_for
from test_infra_app import discover, infra, offered, panel
from test_sections import infra_group, section

SERVICES = ["127.0.0.1:2222", "127.0.0.1:2223", "127.0.0.1:2525", "127.0.0.1:2526", "127.0.0.1:2587"]
CMD = ("nuclei -u " + ",".join(SERVICES) + " -type tcp,javascript,ssl -s low,medium,high,critical,unknown "
       "-etags brute,default-login,dos,intrusive,fuzz -rl 50 -ni -duc -jle nuclei.jsonl")


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def eid(client):
    eid = infra(client, "Nuclei network")
    discover(client, eid)
    with session_scope() as session:     # a web service: web tools get it, the sweep doesn't
        session.add(Service(engagement_id=eid, job_id=0, host="127.0.0.1", port=8443, name="https", tls=True,
                            url="https://127.0.0.1:8443", method="probed", in_scope=True))
        session.commit()
    return eid


def preview(client, eid, target, **opts):
    params = {"target": target, "reset": "1", **{f"opt_{k}": v for k, v in opts.items()}}
    if opts:
        params.pop("reset")
    return client.get(f"/engagements/{eid}/modules/nuclei-network/preview", params=params).json()


def test_offered_all_services_then_each(client, eid):
    page = client.get(f"/engagements/{eid}").text
    assert offered(page, "nuclei-network") == [SWEEP_TARGET] + SERVICES        # no web service, no 2465
    sweep = panel(page, "nuclei-network")
    assert "All 5 discovered non-web services" in sweep
    assert "run-all" not in sweep.split("run-error", 1)[0].replace("run-all-row", "")   # no Run on all button
    # It has a section of its own, before the others
    group = infra_group(page)
    assert group.index('data-section="all-services"') < group.index('data-section="remote"')
    assert 'data-panel="nuclei-network"' not in section(page, "remote")


def test_sweep_command_lists_every_service(client, eid):
    result = preview(client, eid, SWEEP_TARGET)
    assert result["command"] == CMD
    assert result["allowed"] and "Allowed: 5 services" in result["reason"]
    assert "-code" not in result["command"].split()
    one = preview(client, eid, "127.0.0.1:2222")
    assert one["command"].startswith("nuclei -u 127.0.0.1:2222 -type tcp,javascript,ssl")
    # Credential templates can be included off production
    included = preview(client, eid, SWEEP_TARGET, types="all", severity="low", credentials="include", rate="50",
                       oob="off")
    assert "-etags dos,intrusive,fuzz " in included["command"]


def test_credential_checks_never_run_on_production(client):
    eid = infra(client, "Nuclei network prod", prod="127.0.0.1", nonprod="")
    discover(client, eid)
    result = preview(client, eid, SWEEP_TARGET, types="all", severity="low", credentials="include", rate="150",
                     oob="off")
    assert result["production"]
    assert "-etags brute,default-login,dos,intrusive,fuzz" in result["command"]
    assert preview(client, eid, SWEEP_TARGET)["command"].count("-rl 10") == 1     # gentler rate by default


def test_sweep_job_and_coverage(client, eid):
    res = client.post(f"/engagements/{eid}/modules/nuclei-network/run",
                      data={"target": SWEEP_TARGET, "expected_command": CMD}).json()
    assert res["matches_preview"]
    assert wait_for(client, res["job_id"]) == "finished"
    job_page = client.get(f"/jobs/{res['job_id']}").text
    assert "all-services" in job_page
    with session_scope() as session:
        job = session.get(Job, res["job_id"])
        assert sweep_command_members(__import__("json").loads(job.command)) == SERVICES
        command_file = open(os.path.join(job.folder, "command.txt")).read()
    assert ",".join(SERVICES) in command_file               # the evidence records every service
    page = client.get(f"/engagements/{eid}").text
    assert "✓ run on 5 of 5" in panel(page, "nuclei-network")
    for family in ("remote", "mail", "tls"):
        assert "Nuclei ✓" in section(page, family)
    assert "<strong>1 of 4</strong> applicable tools run" in infra_group(page)


def test_sweep_findings_shown_in_sections_without_a_tool(client, eid):
    with session_scope() as session:
        job = session.exec(select(Job).where(Job.engagement_id == eid, Job.module == "nuclei-network")).first()
        session.add(Service(engagement_id=eid, job_id=0, host="127.0.0.1", port=6379, name="redis", method="probed"))
        session.add(Finding(engagement_id=eid, job_id=job.id, module="nuclei-network", severity="high",
                            title="Redis server requires no authentication", target="127.0.0.1:6379",
                            detail="Template: redis-require-auth"))
        session.commit()
        # the sweep that ran didn't include 6379, so cover it with one more finished sweep job
        cmd = ["nuclei", "-u", "127.0.0.1:6379", "-type", "tcp,javascript,ssl", "-duc", "-jle", "nuclei.jsonl"]
        session.add(Job(engagement_id=eid, module="nuclei-network", target="127.0.0.1:6379", status="finished",
                        command=__import__("json").dumps(cmd), options="{}"))
        session.commit()
    page = client.get(f"/engagements/{eid}").text
    databases = section(page, "databases")
    assert "Nuclei ✓" in databases and "No RunBook tool yet" not in databases
    # The section has tools of its own, so sweep findings aren't listed in it: they're on the Findings tab.
    assert 'data-panel="redis"' in databases
    assert 'class="na-tool" data-module="mysql"' in databases      # no MySQL service: not applicable


def test_scope_is_checked_for_every_service_when_the_job_starts(client):
    eid = infra(client, "Nuclei network scope")
    discover(client, eid)
    module = get_module("nuclei-network")
    command = CMD.split()
    with session_scope() as session:
        engagement = session.get(Engagement, eid)
        assert queued_job_check(session, engagement, module, SWEEP_TARGET, command) == ""
        # A service no longer offered (say it was removed) refuses the whole sweep
        tampered = command[:2] + [command[2] + ",127.0.0.1:9999"] + command[3:]
        assert "127.0.0.1:9999 is no longer one of" in queued_job_check(session, engagement, module, SWEEP_TARGET,
                                                                       tampered)
        # Scope edited while the job waited: refused, naming the service
        for entry in session.exec(select(ScopeEntry).where(ScopeEntry.engagement_id == eid)):
            entry.value = "10.0.0.1"
            session.add(entry)
        session.commit()
        reason = queued_job_check(session, engagement, module, SWEEP_TARGET, command)
        assert reason.startswith("127.0.0.1:2222: Not in scope")


def test_not_offered_on_web_engagements(client):
    eid = make_engagement(client, name="Nuclei network web", prod="", nonprod="127.0.0.1")
    page = client.get(f"/engagements/{eid}").text
    assert 'data-module="nuclei-network"' not in page
    res = client.post(f"/engagements/{eid}/modules/nuclei-network/run", data={"target": SWEEP_TARGET})
    assert res.status_code == 400


def test_before_nmap_it_says_what_to_do(client):
    eid = infra(client, "Nuclei network before Nmap")
    page = client.get(f"/engagements/{eid}").text
    assert "Run Nmap first. Infrastructure tools appear here once non-web services are found." in page
    assert 'data-module="nuclei-network"' not in page

