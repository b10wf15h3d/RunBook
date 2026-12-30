"""The engagement's Run, Services and Findings tabs."""
import os
import re
import time

import pytest
from fastapi.testclient import TestClient
from sqlmodel import select

from app.db import session_scope
from app.main import app
from app.models import Finding, Job, Service
from test_app import make_engagement, wait_for


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def infra(client):
    """An infrastructure engagement after real-output discovery (nmap_infra.xml) and an ssh-audit job."""
    eid = make_engagement(client, name="Tabs", scope="127.0.0.1", kind="infra")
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
    for path, active in (("", "Run"), ("/jobs", "Jobs"), ("/services", "Services"), ("/findings", "Findings")):
        bar = tab_bar(client.get(f"/engagements/{infra}{path}").text)
        assert re.search(rf'class="tab active" href="[^"]*">{active}', bar)
        assert 'data-count="services">8<' in bar and 'data-count="jobs">2<' in bar
    counts = client.get(f"/engagements/{infra}/status").json()["counts"]
    assert counts["services"] == 8 and counts["unrated"] == 4 and counts["findings"] > counts["unrated"]
    assert f'<span>{counts["unrated"]}</span> unrated' in tab_bar(client.get(f"/engagements/{infra}").text)


def test_terminal_is_docked_on_every_tab_but_jobs(client, infra):
    for path in ("", "/services", "/map", "/screenshots", "/findings"):
        page = client.get(f"/engagements/{infra}{path}").text
        assert 'id="dock"' in page and page.count('id="live-output"') == 1, path
        assert "RunBook.init" in page, path                      # the script that fills the dock in
    jobs = client.get(f"/engagements/{infra}/jobs").text
    assert 'id="dock"' not in jobs and jobs.count('id="live-output"') == 1


def test_run_tab_has_tools_only(client, infra):
    page = client.get(f"/engagements/{infra}").text
    assert 'class="table findings"' not in page and "History" not in page
    assert 'id="panel-ssh-audit"' in page and 'id="panel-testssl:services"' in page
    # Every section starts closed, tools included; Discovery is only open by default until Nmap has run
    assert page.count("svc-section svc-closed") == page.count('class="card svc-section') > 4
    assert "tool-open" not in page and "data-default-open" not in page
    # Each tool has a labelled button for its options, not just an arrow
    assert page.count('<span class="tool-toggle-text">Show options</span>') == page.count('class="panel" id="panel-')
    fresh = make_engagement(client, name="Fresh", scope="portal.example.test")
    assert client.get(f"/engagements/{fresh}").text.count("data-default-open") == 1


def test_sidebar_lists_every_section(client, infra):
    page = client.get(f"/engagements/{infra}").text
    nav = page.split('id="run-nav-list"', 1)[1].split("</nav>", 1)[0]
    listed = re.findall(r'data-nav="([^"]+)"', nav)
    assert listed[:4] == ["group-discovery", "all-services", "remote", "mail"]
    for name in listed:
        assert f'id="section-{name}"' in page
    remote = nav.split('data-nav="remote"', 1)[1].split("</a>", 1)[0]
    assert "nav-ok" in remote and ">1/1<" in remote              # ssh-audit has run; the rest don't apply
    assert 'nav-missing" href="#section-databases"' in nav


def test_queue_is_listed_and_jobs_can_be_removed(client, monkeypatch):
    eid = make_engagement(client, name="Queue", scope="portal.example.test")
    monkeypatch.setenv("FAKE_DELAY", "0.5")
    monkeypatch.setenv("FAKE_LINES", "20")
    run = lambda: client.post(f"/engagements/{eid}/modules/whatweb/run",
                              data={"target": "https://portal.example.test"}).json()["job_id"]
    first, second, third = run(), run(), run()
    try:
        for _ in range(100):
            status = client.get(f"/engagements/{eid}/status").json()
            if status["running"]:
                break
            time.sleep(0.05)
        running = status["running"][0]
        assert running["id"] == first and running["module_id"] == "whatweb" and running["elapsed"] >= 0
        assert running["command"].startswith("whatweb ") and status["ended"] == 0
        queue = client.get(f"/engagements/{eid}/jobs").text.split("Up next", 1)[1].split("History", 1)[0]
        assert "2 queued" in queue and queue.index(f'data-id="{second}"') < queue.index(f'data-id="{third}"')
        assert client.post(f"/jobs/{third}/remove").status_code == 200
        # Remove never stops a job that has already started
        assert client.post(f"/jobs/{first}/remove").status_code == 409
        status = client.get(f"/engagements/{eid}/status").json()
        assert status["running"][0]["id"] == first and [j["id"] for j in status["queued"]] == [second]
        assert status["ended"] == 1
        page = client.get(f"/engagements/{eid}/jobs").text
        assert "Removed from the queue before it started" in page.split("History", 1)[1]
    finally:
        client.post("/stop-all")
        for job_id in (first, second, third):
            wait_for(client, job_id)


def test_jobs_filter_and_latest_ten(client):
    eid = make_engagement(client, name="Many jobs", scope="portal.example.test")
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
    page = client.get(f"/engagements/{eid}/jobs").text
    jobs = page.split('<span class="panel-title">History</span>', 1)[1]
    assert jobs.count('<a href="/jobs/') == 10 and "Latest 10 of 12" in jobs and "Failed (1)" in jobs
    assert client.get(f"/engagements/{eid}/jobs?all_jobs=1").text.split('<span class="panel-title">History</span>', 1)[1] \
        .count('<a href="/jobs/') == 12
    failed = client.get(f"/engagements/{eid}/jobs?jobs=failed").text.split('<span class="panel-title">History</span>', 1)[1]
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
    assert 'class="group-row"' in grouped and '<strong class="mono">127.0.0.1</strong>' in grouped
    flat = client.get(f"/engagements/{infra}/findings", params={"group": "0"}).text
    assert 'class="group-row"' not in flat


@pytest.fixture
def rated(client):
    """Two hosts: a.example.test has only unrated findings, z.example.test a high one and an info one."""
    eid = make_engagement(client, name="Rating", scope="a.example.test\nz.example.test")
    with session_scope() as session:
        for host, title, severity in (("a", "First", "unrated"), ("a", "Second", "unrated"),
                                      ("z", "Bad", "high"), ("z", "Note", "info")):
            session.add(Finding(engagement_id=eid, job_id=1, module="nikto", target=f"https://{host}.example.test",
                                title=title, severity=severity))
        session.commit()
        ids = {f.title: f.id for f in session.exec(select(Finding).where(Finding.engagement_id == eid))}
    return eid, ids


def test_worst_target_comes_first(client, rated):
    eid, ids = rated
    hosts = lambda: re.findall(r'<strong class="mono">([^<]+)</strong>', client.get(f"/engagements/{eid}/findings").text)
    assert hosts() == ["z.example.test", "a.example.test"]
    client.post(f"/findings/{ids['Second']}", data={"severity": "critical"})
    assert hosts() == ["a.example.test", "z.example.test"]            # your rating counts
    page = client.get(f"/engagements/{eid}/findings").text
    assert page.index("Second</summary>") < page.index("First</summary>")


def test_rating_a_finding(client, rated):
    eid, ids = rated
    counts = lambda: client.get(f"/engagements/{eid}/status").json()["counts"]
    assert (counts()["findings"], counts()["unrated"]) == (4, 2)
    res = client.post(f"/findings/{ids['First']}", data={"severity": "medium"})
    assert res.json()["severity"] == "medium" and counts()["unrated"] == 1
    page = client.get(f"/engagements/{eid}/findings", params={"sev": "medium"}).text
    assert "First</summary>" in page and "Second</summary>" not in page and "Tool said unrated" in page
    with session_scope() as session:
        assert session.get(Finding, ids["First"]).severity == "unrated"        # the tool's rating is kept
    assert "severity unrated -&gt; medium" in client.get(f"/engagements/{eid}/activity").text
    # Exports use your rating and keep the tool's beside it
    data = client.get(f"/engagements/{eid}/findings.json").json()
    first = next(i for i in data["issues"] if i["title"] == "First")
    assert (first["severity"], first["tool_severity"]) == ("medium", "unrated")
    assert (first["findings"][0]["severity"], first["findings"][0]["tool_severity"]) == ("medium", "unrated")
    for name in ("issues.csv", "findings.csv"):
        text = client.get(f"/engagements/{eid}/{name}").text
        assert text.splitlines()[0].endswith(",tool_severity,retest") and "medium" in text
    # Back to the tool's
    assert client.post(f"/findings/{ids['First']}", data={"severity": "tool"}).json()["severity"] == "unrated"
    assert counts()["unrated"] == 2
    assert client.post(f"/findings/{ids['First']}", data={"severity": "awful"}).status_code == 400
    # Several at once
    both = f"{ids['First']},{ids['Second']}"
    res = client.post(f"/engagements/{eid}/findings/bulk", data={"ids": both, "severity": "low"})
    assert res.json() == {"ok": True, "changed": 0, "rated": 2, "noted": 0} and counts()["unrated"] == 0
    assert client.post(f"/engagements/{eid}/findings/bulk", data={"ids": both, "severity": "awful"}).status_code == 400
    assert "Severity of 2 finding(s) set to low" in client.get(f"/engagements/{eid}/activity").text


def test_tab_and_page_count_the_same_issues(client, infra):
    counts = client.get(f"/engagements/{infra}/status").json()["counts"]
    page = client.get(f"/engagements/{infra}/findings").text
    assert counts["findings"] == int(re.search(r"Showing \d+ of (\d+) issue", page)[1])


def test_bulk_triage(client, infra):
    with session_scope() as session:
        ids = list(session.exec(select(Finding.id).where(Finding.engagement_id == infra,
                                                         Finding.severity == "unrated").limit(2)))
    res = client.post(f"/engagements/{infra}/findings/bulk", data={"ids": ",".join(map(str, ids)), "triage": "confirmed"})
    assert res.json() == {"ok": True, "changed": 2, "rated": 0, "noted": 0}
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


def test_services_offer_what_has_not_run_first(client):
    eid = make_engagement(client, name="Left to run", scope="https://left.example.test")
    with session_scope() as session:
        session.add(Service(engagement_id=eid, job_id=0, host="left.example.test", port=443, name="https", tls=True,
                            url="https://left.example.test", method="probed", in_scope=True))
        for module, status in (("katana", "finished"), ("wafw00f", "finished"), ("whatweb", "failed")):
            session.add(Job(engagement_id=eid, module=module, target="https://left.example.test", status=status,
                            parse_status="ok" if status == "finished" else ""))
        session.commit()
    row = client.get(f"/engagements/{eid}/services").text.split('<td class="nowrap">443/tcp</td>', 1)[1].split("</tr>", 1)[0]
    names = re.findall(r'<a class="act(?: act-done)?"[^>]*>([^<]+)</a>', row)
    assert names[0] == "WhatWeb"                                  # it failed, so it's still to run
    assert names[-2:] == ["✓ Katana", "✓ wafw00f"]                # done: last, and ticked
    assert f"2 of {len(names)} run" in row
    with session_scope() as session:
        for name in ("shcheck", "whatweb", "webcheck", "testssl", "nikto", "nuclei", "feroxbuster", "ffuf"):
            session.add(Job(engagement_id=eid, module=name, target="https://left.example.test", status="finished", parse_status="ok"))
        session.commit()
    row = client.get(f"/engagements/{eid}/services").text.split('<td class="nowrap">443/tcp</td>', 1)[1].split("</tr>", 1)[0]
    assert f"✓ All {len(names)} run" in row and "run again…" in row


def test_activity_log_search_and_limit(client, monkeypatch):
    from app import main
    from app.db import log_activity
    eid = make_engagement(client, name="Long log")
    with session_scope() as session:
        for n in range(30):
            log_activity(session, eid, "job finished" if n % 2 else "job started", f"Job #{n} nikto 100%_done {n}")
    url = f"/engagements/{eid}/activity"
    rows = lambda page: page.count('<td class="mono small">')
    page = client.get(url).text
    total = rows(page)
    assert total >= 30 and f"{total} entries" in page
    found = client.get(url, params={"q": "nikto #7"}).text
    assert rows(found) == 1 and f"1 of {total} entries" in found
    assert rows(client.get(url, params={"q": "100%_done"}).text) == 30 and rows(client.get(url, params={"q": "1%0"}).text) == 0
    assert rows(client.get(url, params={"action": "job started"}).text) == 15
    assert "No entries match." in client.get(url, params={"q": "nothing like this"}).text
    # It says so when older entries are left out
    monkeypatch.setattr(main, "ACTIVITY_SHOWN", 10)
    short = client.get(url, params={"q": "nikto"}).text
    assert rows(short) == 10 and "Showing the latest 10 of 30" in short and 'href="?q=nikto&amp;all=1"' in short
    assert rows(client.get(url, params={"q": "nikto", "all": "1"}).text) == 30
