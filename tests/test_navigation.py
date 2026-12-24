"""Getting around: the engagements list, the job page's tabs, and pages that don't exist."""
from datetime import date, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, SQLModel, create_engine

from app.db import session_scope
from app.main import app
from app.models import Engagement, Finding, Job, ScopeEntry
from app.views import engagement_rows, when
from test_app import make_engagement, wait_for

BROWSER = {"accept": "text/html,application/xhtml+xml"}
NOW = datetime(2026, 12, 23, 15, 0)


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def test_engagement_rows():
    engine = create_engine("sqlite://")
    SQLModel.metadata.create_all(engine)
    day = lambda n: NOW.date() + timedelta(days=n)
    with Session(engine) as session:
        for n, (name, start, end) in enumerate((("Old", -44, -25), ("Yesterday", -9, -1), ("Later", 12, 16),
                                                ("Long", -22, 39), ("Short", -8, 5)), 9001):
            session.add(Engagement(id=n, name=name, start_date=day(start), end_date=day(end)))
        session.add(ScopeEntry(engagement_id=9004, value="a.example.test"))
        session.add(Job(engagement_id=9004, module="nmap", target="a", status="finished", finished_at=NOW - timedelta(hours=1)))
        session.add(Job(engagement_id=9004, module="nikto", target="a", status="running"))
        session.add(Job(engagement_id=9004, module="nuclei", target="a", status="queued"))
        for severity, rating, triage in (("high", "", "new"), ("unrated", "", "new"), ("unrated", "low", "new"),
                                         ("critical", "", "false_positive"), ("info", "", "new")):
            session.add(Finding(engagement_id=9004, job_id=1, module="nikto", target="https://a.example.test",
                                title=f"{severity}{rating}", severity=severity, rating=rating, triage=triage))
        session.commit()
        from sqlmodel import select
        rows = engagement_rows(session, list(session.exec(select(Engagement))), NOW)
    # Ending soonest first, then what hasn't started; ended ones apart, latest first
    assert [r["e"].name for r in rows["current"]] == ["Short", "Long", "Later"]
    assert [(r["e"].name, r["status"]) for r in rows["ended"]] == [("Yesterday", "Ended yesterday"), ("Old", "Ended 25 days ago")]
    long = rows["current"][1]
    assert (long["targets"], long["running"], long["ran"], long["queued"], long["jobs"]) == (1, "Nikto", 1, 1, 3)
    assert long["last"] == "Nmap, today 14:00" and long["dates"] == "1 Dec 2026 to 31 Jan 2027"
    # Your ratings count, false positives don't
    assert long["counts"] == [("high", 1), ("low", 1)] and long["to_rate"] == 1
    assert rows["current"][0]["dates"] == "15 Dec to 28 Dec 2026"


def test_when():
    assert when(datetime(2026, 12, 23, 9, 5), NOW) == "today 09:05"
    assert when(datetime(2026, 12, 22, 23, 59), NOW) == "yesterday 23:59"
    assert when(datetime(2026, 11, 27, 16, 42), NOW) == "27 Nov 16:42"
    assert when(datetime(2025, 11, 27, 16, 42), NOW) == "27 Nov 2025 16:42"


def test_list_puts_ended_engagements_apart(client):
    today = date.today()
    live = make_engagement(client, name="Still going")
    with session_scope() as session:
        done = Engagement(name="All done", start_date=today - timedelta(days=9), end_date=today - timedelta(days=2))
        session.add(done)
        session.commit()
        done_id = done.id
    page = client.get("/").text
    current, ended = page.split('id="ended-engagements"', 1)
    assert f'href="/engagements/{live}"' in current and f'href="/engagements/{done_id}"' not in current
    assert f'href="/engagements/{done_id}"' in ended and "Ended 2 days ago" in ended
    assert ended.split(">", 1)[0].strip() == ""                         # starts closed
    for link in ("edit", "activity", "export.zip"):
        assert f'href="/engagements/{live}/{link}"' in current


def test_every_engagement_page_keeps_the_tabs(client):
    eid = make_engagement(client, name="Tabs everywhere")
    job = client.post(f"/engagements/{eid}/modules/nikto/run", data={"target": "https://portal.example.test"}).json()["job_id"]
    wait_for(client, job)
    for path in (f"/jobs/{job}", f"/engagements/{eid}/activity", f"/engagements/{eid}/edit"):
        page = client.get(path).text
        assert 'id="tabbar"' in page and 'class="engagement-switch"' in page, path
        assert "RunBook.init" in page, path                              # live counts
        assert page.count('id="live-output"') == 1, path
    assert 'class="tab active" href="/engagements/%d/jobs"' % eid in client.get(f"/jobs/{job}").text
    # Still there when a save is refused; not on pages without an engagement
    refused = client.post(f"/engagements/{eid}", data={"name": "", "start_date": "2026-02-01", "end_date": "2026-01-01",
                                                       "kind": "web", "prod": "a.example.test"})
    assert "Fix these before saving" in refused.text and 'id="tabbar"' in refused.text
    for path in ("/activity", "/engagements/new"):
        assert 'id="tabbar"' not in client.get(path).text


def test_job_page_puts_findings_first(client):
    eid = make_engagement(client, name="Job page")
    job = client.post(f"/engagements/{eid}/modules/nikto/run", data={"target": "https://portal.example.test"}).json()["job_id"]
    wait_for(client, job)
    page = client.get(f"/jobs/{job}").text
    assert page.index("Findings from this job") < page.index('id="live-output"') < page.index("Raw files")
    assert 'class="severity sev-unrated" data-id="' in page and 'class="job-summary"' in page
    assert "<dt>Took</dt>" in page and "<dt>Exit code</dt><dd>0</dd>" in page
    assert "<dt>Tests</dt><dd>All except denial of service</dd>" in page        # worded as in the tool's panel


def test_a_page_that_does_not_exist(client):
    for path in ("/engagements/999999", "/jobs/999999", "/engagements/abc", "/nothing-here"):
        res = client.get(path, headers=BROWSER)
        assert res.status_code == 404 and "Go to your engagements" in res.text and '{"detail"' not in res.text, path
        assert "Content-Security-Policy" in res.headers
    assert "Engagement not found" in client.get("/engagements/999999", headers=BROWSER).text
    # RunBook's own scripts and curl still get JSON
    assert client.get("/engagements/999999").json() == {"detail": "Engagement not found"}
    assert client.get("/engagements/abc").status_code == 422
    # Other errors are unchanged
    assert client.post("/findings/999999", data={"triage": "new"}).status_code == 404


def test_finished_targets_are_ticked_and_linked(client):
    eid = make_engagement(client, name="Ticks", prod="", nonprod="https://a.example.test\nhttps://b.example.test")
    panel = lambda: client.get(f"/engagements/{eid}").text.split('id="panel-nikto"', 1)[1].split('class="panel"', 1)[0]
    assert "✓" not in panel().split("tool-body")[0] and "href=" not in panel().split("</a>")[0]
    run = lambda t: client.post(f"/engagements/{eid}/modules/nikto/run", data={"target": t}).json()["job_id"]
    first = run("https://a.example.test")
    wait_for(client, first)
    assert '<option value="https://a.example.test">✓ https://a.example.test' in panel()
    assert '<option value="https://b.example.test">https://b.example.test' in panel()
    assert f'href="/jobs/{first}"' in panel() and "run on 1 of 2" in panel()
    second = run("https://a.example.test")
    wait_for(client, second)
    assert f'href="/jobs/{second}"' in panel()                      # the latest


def test_run_again_link(client):
    from urllib.parse import parse_qs, urlsplit
    eid = make_engagement(client, name="Again", prod="", nonprod="https://a.example.test")
    job = client.post(f"/engagements/{eid}/modules/nikto/run",
                      data={"target": "https://a.example.test", "opt_pause": "2"}).json()["job_id"]
    wait_for(client, job)
    page = client.get(f"/jobs/{job}").text
    link = page.split('title="Opens Nikto with this target', 1)[0].rsplit('href="', 1)[1].split('"', 1)[0].replace("&amp;", "&")
    assert link in client.get(f"/engagements/{eid}/jobs").text.replace("&amp;", "&")
    url = urlsplit(link)
    query = {k: v[0] for k, v in parse_qs(url.query).items()}
    assert url.path == f"/engagements/{eid}" and url.fragment == "panel-nikto"
    assert (query["tool"], query["target"], query["again"]) == ("nikto", "https://a.example.test", str(job))
    with session_scope() as session:
        import json
        saved = json.loads(session.get(Job, job).options)
        engagement = session.get(Engagement, eid)
        from app.views import run_again_link
        assert {k[4:]: v for k, v in query.items() if k.startswith("opt_")} == {k: v for k, v in saved.items() if v}
        make = lambda **kw: run_again_link(engagement, Job(**{"id": 7, "engagement_id": eid, "module": "nikto", "target": "https://a.example.test",
                                                             "status": "failed", "options": "{}", **kw}))
        assert make() and not make(status="running") and not make(status="queued")
        assert not make(module="ssh-audit", target="a:22") and not make(module="gone")      # not offered here
        assert "auth=Admin" in make(auth_name="Admin") and "auth" not in make()
        engagement.kind = "infra"                                          # testssl.sh has two panels there
        assert "tool=testssl%3Aweb&" in make(module="testssl")
        assert "tool=testssl%3Aservices&" in make(module="testssl", target="a.example.test:25")
        session.rollback()
    status = client.get(f"/engagements/{eid}/status").json()
    assert status["last_ended"]["id"] == job and status["last_ended"]["status"] == "finished"


def test_new_engagement_needs_an_end_date(client):
    page = client.get("/engagements/new").text
    assert f'name="start_date" value="{date.today()}"' in page and 'name="end_date" value="" required' in page
    res = client.post("/engagements", data={"name": "No end", "start_date": str(date.today()), "end_date": "",
                                            "kind": "web", "prod": "a.example.test"})
    assert "Enter valid start and end dates" in res.text
