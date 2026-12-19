"""The engagement's Run, Services and Findings tabs."""
import os
import re

import pytest
from fastapi.testclient import TestClient
from sqlmodel import select

from app.db import session_scope
from app.main import app
from app.models import Finding, Service
from test_app import make_engagement, wait_for


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def infra(client):
    """An infrastructure engagement after real-output discovery (nmap_infra.xml) and an ssh-audit job."""
    eid = make_engagement(client, name="Tabs", prod="", nonprod="127.0.0.1", kind="infra")
    os.environ["FAKE_NMAP_FIXTURE"] = "nmap_infra.xml"
    try:
        job = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "127.0.0.1"}).json()["job_id"]
        assert wait_for(client, job) == "finished"
    finally:
        del os.environ["FAKE_NMAP_FIXTURE"]
    job = client.post(f"/engagements/{eid}/modules/ssh-audit/run", data={"target": "127.0.0.1:2223"}).json()["job_id"]
    assert wait_for(client, job) == "finished"
    with session_scope() as session:   # one service out of scope, and one Nmap only guessed from the port
        session.add(Service(engagement_id=eid, job_id=0, host="198.51.100.7", port=22, name="ssh", method="probed"))
        session.add(Service(engagement_id=eid, job_id=0, host="127.0.0.1", port=161, protocol="udp", name="snmp",
                            method="table"))
        session.commit()
    return eid


def tab_bar(page):
    return page.split('<nav class="tabbar"', 1)[1].split("</nav>", 1)[0]


def test_tab_bar_on_every_tab(client, infra):
    for path, active in (("", "Run"), ("/services", "Services"), ("/findings", "Findings")):
        bar = tab_bar(client.get(f"/engagements/{infra}{path}").text)
        assert re.search(rf'class="tab active" href="[^"]*">{active}', bar)
        assert 'data-count="services">8<' in bar and 'id="jobstrip"' in bar
    counts = client.get(f"/engagements/{infra}/status").json()["counts"]
    assert counts["services"] == 8 and counts["unrated"] == 4 and counts["findings"] > counts["unrated"]
    assert f'<span>{counts["unrated"]}</span> unrated' in tab_bar(client.get(f"/engagements/{infra}").text)


def test_run_tab_keeps_tools_terminal_and_jobs_only(client, infra):
    page = client.get(f"/engagements/{infra}").text
    assert 'id="live-output"' in page and '<span class="panel-title">Jobs</span>' in page
    assert 'class="table findings"' not in page and '<span class="panel-title">Discovered services' not in page
    assert page.index('id="live-output"') < page.index('<span class="panel-title">Jobs</span>')
    # A collapsed group lists what each tool is offered
    infra_group = page.split('data-group="infra"', 1)[1].split('class="panel-group"', 1)[0]
    assert 'class="group-toggle"' in infra_group
    assert 'ssh-audit <span class="count">2 SSH services</span>' in infra_group
    assert 'Mail DNS records <span class="count">none yet</span>' in infra_group
    assert 'id="panel-ssh-audit"' in page and 'id="panel-testssl:services"' in page


def test_jobs_filter_and_latest_ten(client):
    eid = make_engagement(client, name="Many jobs", prod="portal.example.test")
    os.environ["FAKE_LINES"] = "1"
    try:
        ids = [client.post(f"/engagements/{eid}/modules/whatweb/run",
                           data={"target": "https://portal.example.test"}).json()["job_id"] for _ in range(11)]
        for job_id in ids:
            wait_for(client, job_id)
        os.environ["FAKE_EXIT"] = "1"   # read when a job runs, so only the next job fails
        ids.append(client.post(f"/engagements/{eid}/modules/whatweb/run",
                               data={"target": "https://portal.example.test"}).json()["job_id"])
        for job_id in ids:
            wait_for(client, job_id)
    finally:
        os.environ.pop("FAKE_LINES"), os.environ.pop("FAKE_EXIT")
    page = client.get(f"/engagements/{eid}").text
    jobs = page.split('<span class="panel-title">Jobs</span>', 1)[1]
    assert jobs.count('<a href="/jobs/') == 10 and "Latest 10 of 12" in jobs and "Failed (1)" in jobs
    assert client.get(f"/engagements/{eid}?all_jobs=1").text.split('<span class="panel-title">Jobs</span>', 1)[1] \
        .count('<a href="/jobs/') == 12
    failed = client.get(f"/engagements/{eid}?jobs=failed").text.split('<span class="panel-title">Jobs</span>', 1)[1]
    assert failed.count('<a href="/jobs/') == 1 and f'href="/jobs/{ids[-1]}"' in failed


def test_services_grouped_with_filters(client, infra):
    page = client.get(f"/engagements/{infra}/services").text
    hosts = re.findall(r'<summary class="hosthead"><strong class="mono">([^<]+)</strong>', page)
    assert hosts == ["127.0.0.1"]                                  # in scope only, by default
    assert "198.51.100.7" not in page and "Showing 7 of 8 services" in page
    everything = client.get(f"/engagements/{infra}/services", params={"scope": "0"}).text
    assert "198.51.100.7" in everything and "out of scope" in everything
    udp = client.get(f"/engagements/{infra}/services", params={"proto": "udp"}).text
    assert "161/udp" in udp and "2222/tcp" not in udp
    identified = client.get(f"/engagements/{infra}/services", params={"identified": "1"}).text
    assert "161/udp" not in identified and "2465/tcp" not in identified and "2222/tcp" in identified
    search = client.get(f"/engagements/{infra}/services", params={"q": "openssh"}).text
    assert "2222/tcp" in search and "2525/tcp" not in search
    none = client.get(f"/engagements/{infra}/services", params={"q": "nothing-matches"}).text
    assert "No services match these filters (8 discovered)" in none


def test_services_run_a_tool_links(client, infra):
    page = client.get(f"/engagements/{infra}/services").text
    ssh = page.split("<td class=\"nowrap\">2223/tcp</td>", 1)[1].split("</tr>", 1)[0]
    assert f'href="/engagements/{infra}?tool=ssh-audit&amp;target=127.0.0.1%3A2223#panel-ssh-audit"' in ssh
    smtp = page.split("<td class=\"nowrap\">2525/tcp</td>", 1)[1].split("</tr>", 1)[0]
    assert ">SMTP</a>" in smtp and "tool=testssl%3Aservices" in smtp
    unidentified = page.split("<td class=\"nowrap\">2465/tcp</td>", 1)[1].split("</tr>", 1)[0]
    assert 'class="act"' not in unidentified                      # nothing is offered a guessed service


def test_findings_filters(client, infra):
    page = client.get(f"/engagements/{infra}/findings").text
    assert "ssh-audit FAIL: using broken SHA-1 hash algorithm" in page
    assert "Open port 2222/tcp" not in page and "Show info (" in page   # info hidden by default
    total = int(re.search(r"Showing (\d+) of (\d+)", page)[2])
    full = client.get(f"/engagements/{infra}/findings", params={"sev": "unrated,info"}).text
    assert "Open port 2222/tcp" in full and f"Showing {total} of {total}" in full
    nothing = client.get(f"/engagements/{infra}/findings", params={"sev": "none"}).text
    assert "No findings match these filters" in nothing
    by_tool = client.get(f"/engagements/{infra}/findings", params={"sev": "unrated,info", "module": "nmap"}).text
    assert "Open port 2222/tcp" in by_tool and "ssh-audit FAIL" not in by_tool
    search = client.get(f"/engagements/{infra}/findings", params={"sev": "unrated,info", "q": "sha-1"}).text
    assert "using broken SHA-1" in search and "Open port" not in search
    grouped = client.get(f"/engagements/{infra}/findings").text
    assert '<tr class="grouprow">' in grouped and '<span class="mono">127.0.0.1</span>' in grouped
    flat = client.get(f"/engagements/{infra}/findings", params={"group": "0"}).text
    assert '<tr class="grouprow">' not in flat


def test_bulk_triage(client, infra):
    with session_scope() as session:
        ids = list(session.exec(select(Finding.id).where(Finding.engagement_id == infra,
                                                         Finding.severity == "unrated").limit(2)))
    res = client.post(f"/engagements/{infra}/findings/bulk", data={"ids": ",".join(map(str, ids)), "triage": "confirmed"})
    assert res.json() == {"ok": True, "changed": 2, "noted": 0}
    page = client.get(f"/engagements/{infra}/findings", params={"triage": "confirmed"}).text
    assert len(re.findall(r'class="pick" value="(\d+)"', page)) == 2
    log = client.get(f"/engagements/{infra}/activity").text
    assert "Bulk triage of 2 finding(s) to Confirmed" in log
    other = make_engagement(client, name="Other engagement")
    assert client.post(f"/engagements/{other}/findings/bulk", data={"ids": str(ids[0]), "triage": "new"}).status_code == 400
    assert client.post(f"/engagements/{infra}/findings/bulk", data={"ids": str(ids[0]), "triage": "maybe"}).status_code == 400
    # Marking an unrated finding as a false positive takes it out of the tab's "unrated" count
    before = client.get(f"/engagements/{infra}/status").json()["counts"]["unrated"]
    client.post(f"/engagements/{infra}/findings/bulk", data={"ids": str(ids[0]), "triage": "false_positive"})
    assert client.get(f"/engagements/{infra}/status").json()["counts"]["unrated"] == before - 1
