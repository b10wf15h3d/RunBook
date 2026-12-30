"""The Web group on web engagements, split into sections by kind of test, with progress."""
import html
import re

import pytest
from fastapi.testclient import TestClient
from sqlmodel import select

from app.db import session_scope
from app.main import app
from app.models import Finding, Job, Service
from app.registry import all_modules
from app.sections import WEB_BY_ID, web_family_of
from test_app import make_engagement
from test_cms import run

A, B = "https://a.example.test", "https://b.example.test"
ALL = [A, "http://a.example.test", B, "http://b.example.test"]


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def site(client):
    return make_engagement(client, name="Web sections", scope="a.example.test\nb.example.test")


def web_group(page: str) -> str:
    return page.split('data-group="web"', 1)[1].split('<section class="panel-group"', 1)[0]


def section(page: str, family: str) -> str:
    return web_group(page).split(f'data-section="web-{family}"', 1)[1].split('data-section="', 1)[0]


def live(page: str, key: str) -> str:
    return page.split(f'data-live="{key}">', 1)[1].split("</span></span>", 1)[0]


def menu(page: str, key: str) -> tuple[list[str], dict[str, str]]:
    """A tool's target menu: the targets "Run on all" covers, and the ones it leaves out with why."""
    select = page.split(f'data-panel="{key}"', 1)[1].split('class="target"', 1)[1].split("</select>", 1)[0]
    main, _, rest = select.partition("<optgroup")
    return (re.findall(r'<option value="([^"]+)">', main),
            {url: html.unescape(text).split(" · ", 1)[1] for url, text in re.findall(r'<option value="([^"]+)">([^<]*)<', rest)})


def finished(eid: int, module: str, target: str) -> None:
    with session_scope() as session:
        session.add(Job(engagement_id=eid, module=module, target=target, status="finished", parse_status="ok"))
        session.commit()


def test_every_web_tool_has_a_section():
    for module in all_modules():
        if module.group == "web":
            assert web_family_of(module).id in WEB_BY_ID, f"{module.id} has no web section"


def test_sections_in_order_with_targets(client, site):
    page = client.get(f"/engagements/{site}").text
    ids = re.findall(r'data-section="web-([a-z]+)"', web_group(page))
    assert ids == ["fingerprint", "crawl", "headers", "vuln", "cms"]
    fp = section(page, "fingerprint")
    assert 'data-module="wafw00f"' in fp and 'data-module="whatweb"' in fp
    for name in ("katana", "feroxbuster", "ffuf"):
        assert f'data-module="{name}"' in section(page, "crawl")
    assert 'data-module="shcheck"' in section(page, "headers") and 'data-module="testssl"' in section(page, "headers")
    assert 'data-module="webcheck"' in section(page, "headers") and "Headers, cookies, CORS and TLS" in page
    assert 'data-module="nikto"' in section(page, "vuln") and 'data-module="nuclei"' in section(page, "vuln")
    assert "Not run yet" in live(page, "badge-web-fingerprint")
    assert [n for n in re.findall(r'class="nav-label">(\d [A-Za-z]+)<', page)] == [
        "1 Identify", "2 Content", "3 Configuration", "4 Vulnerabilities", "5 CMS"]
    # Each tool has its own target menu, Run, and Run on all. Nothing is left out before httpx has checked.
    assert menu(page, "whatweb") == (ALL, {}) and menu(page, "testssl") == ([A, B], {})
    assert ">Run on all 4</button>" in fp and "Run on all 4 web targets" in fp
    assert "4 web targets. <strong>0 of 38</strong> tool runs done" in page and 'id="sites"' not in page


def test_progress_badges(client, site):
    for target in ALL:
        finished(site, "wafw00f", target)
    finished(site, "whatweb", A)
    finished(site, "katana", A)
    page = client.get(f"/engagements/{site}").text
    # wafw00f on every target, WhatWeb on one: one of the two tools is fully run.
    assert "1 of 2 tools run" in live(page, "badge-web-fingerprint")
    assert "✓ run on 4 of 4" in page.split('data-live="status-wafw00f')[1].split("</span>")[0]
    whatweb = page.split('data-live="status-whatweb')[1].split("</span>")[0]
    assert "run on 1 of 4" in whatweb and "✓" not in whatweb
    assert 'pill-pending panel-status" data-live="status-whatweb' in page
    assert "0 of 3 tools run" in live(page, "badge-web-crawl")
    assert "Not run yet" in live(page, "badge-web-vuln")
    assert "<strong>6 of 38</strong> tool runs done" in page
    assert f">✓ {A}<" in page and f">✓ {B}<" in section(page, "fingerprint")      # wafw00f only
    for target in ALL[1:]:
        finished(site, "whatweb", target)
    page = client.get(f"/engagements/{site}").text
    assert 'pill-ok">✓ 2 of 2 tools run' in live(page, "badge-web-fingerprint")


def test_cms_section_names_what_was_detected(client, monkeypatch):
    eid = make_engagement(client, name="Web sections CMS", scope="blog.example.test")
    monkeypatch.setenv("FAKE_WHATWEB_FIXTURE", "whatweb_wordpress.json")
    _, status = run(client, eid, "whatweb", "https://blog.example.test")
    assert status == "finished"
    page = client.get(f"/engagements/{eid}").text
    cms = section(page, "cms")
    assert "Detected: WordPress (WhatWeb)" in cms and 'data-module="wpscan"' in cms
    assert "Not detected (2)" in cms and 'data-undetected="joomscan"' in cms
    assert "Not run yet" in live(page, "badge-web-cms")
    assert "https://blog.example.test/wp" in menu(page, "wpscan")[0]


def test_infrastructure_engagements(client):
    eid = make_engagement(client, name="Web sections infra", scope="192.0.2.0/29", kind="infra")
    page = client.get(f"/engagements/{eid}").text
    assert 'data-section="web-' not in page      # nothing until Nmap finds a web service
    def service(ip, **probe):
        return Service(job_id=0, host=ip, port=443, name="https", in_scope=True, url=f"https://{ip}", **probe)
    add(eid, service("192.0.2.1", probe_live=True, probe_status=200), service("192.0.2.2"), service("192.0.2.3", probe_live=False))
    page = client.get(f"/engagements/{eid}").text
    # Nmap found them all, so one httpx hasn't checked isn't a guess and isn't left out.
    assert menu(page, "whatweb") == (["https://192.0.2.1", "https://192.0.2.2"], {"https://192.0.2.3": "no HTTP response"})
    assert "Run on all 2 web targets" in page
    assert "1 Identify" in page and ">Web</div>" in page


def add(eid, *rows):
    with session_scope() as session:
        for row in rows:
            row.engagement_id = eid
            session.add(row)
        session.commit()


def probe(url, live, status=None, title=""):
    host = url.split("//")[1].split(":")[0]
    return Service(job_id=0, host=host, port=443, url=url, in_scope=True, probe_live=live, probe_status=status,
                   probe_title=title, engagement_id=0)


def test_targets_httpx_has_checked(client):
    """Run on all leaves out what leads nowhere, but never what's in the scope as a URL or has been tested."""
    eid = make_engagement(client, name="Sites", scope="a.example.test\nb.example.test\n192.0.2.7\nhttps://gone.example.test")
    add(eid, probe(A, True, 200, "Shop"), probe("http://a.example.test", True, 301), probe(B, False), probe("https://gone.example.test", False),
        Finding(engagement_id=0, job_id=0, module="httpx", target="http://a.example.test", title="Web service: HTTP 301",
                severity="info", detail="Status: 301\nRedirects to: https://a.example.test/"))
    page = client.get(f"/engagements/{eid}").text
    main, out = menu(page, "whatweb")
    assert set(main) == {A, "https://gone.example.test"}
    assert out == {"http://a.example.test": f"redirects to {A}", B: "no HTTP response", **{u: "not checked by httpx" for u in (
        "http://b.example.test", "https://192.0.2.7", "http://192.0.2.7")}}
    assert "Run on all 2 web targets" in page and "2 web targets, and 5 more that Run on all leaves out." in page
    assert f"{A} · HTTP 200 · Shop" in page
    # They can still be run on one at a time, and then they're counted
    res = client.post(f"/engagements/{eid}/modules/whatweb/run", data={"target": B})
    assert res.status_code == 200
    finished(eid, "nikto", B)
    assert B in menu(client.get(f"/engagements/{eid}").text, "whatweb")[0]


def test_a_redirect_elsewhere_is_not_left_out(client):
    eid = make_engagement(client, name="Redirect out", scope="a.example.test")
    add(eid, probe(A, True, 302), Finding(engagement_id=0, job_id=0, module="httpx", target=A, title="Web service", severity="info",
                                          detail="Redirects to: https://login.elsewhere.test/"))
    assert A in menu(client.get(f"/engagements/{eid}").text, "whatweb")[0]


def test_run_on_the_targets_ticked(client, site):
    url = f"/engagements/{site}/modules/wafw00f/run-all"
    res = client.post(url, data={"targets": f"{A}\n{B}"})
    assert res.status_code == 200 and res.json()["count"] == 2
    with session_scope() as session:
        assert sorted(session.get(Job, i).target for i in res.json()["job_ids"]) == [A, B]
    assert client.post(url, data={"targets": ""}).status_code == 400
    assert client.post(url, data={}).status_code == 400
    # Never anything the tool isn't offered, and then nothing at all is queued
    assert client.post(url, data={"targets": f"{A}\nhttps://evil.test"}).status_code == 409
    assert client.post(f"/engagements/{site}/modules/testssl/run-all", data={"targets": "http://a.example.test"}).status_code == 409
    # Ask the database: the Jobs page changes by itself while the two accepted jobs run.
    with session_scope() as session:
        jobs = session.exec(select(Job.id).where(Job.engagement_id == site)).all()
    assert sorted(jobs) == sorted(res.json()["job_ids"])
    infra = make_engagement(client, name="Sites infra", scope="127.0.0.1", kind="infra")
    assert client.post(f"/engagements/{infra}/modules/ssh-audit/run-all", data={"targets": "127.0.0.1:22"}).status_code == 400
