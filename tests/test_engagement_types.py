"""Engagement types (Web application, External infrastructure) and the grouped module panels."""
import os
import re

import pytest
from fastapi.testclient import TestClient

from app.main import app
from test_app import findings_text, make_engagement, services_text, wait_for


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def infra_module(client):
    """A stand-in Infrastructure module that runs the fake nmap, so its jobs can be queued and run."""
    from app import registry
    from modules.base import Module, ParseResult

    class Banner(Module):
        id = "banner"
        name = "Banner grab"
        binary = "nmap"
        target_type = "host"
        group = "infra"
        order = 990

        def build_command(self, target, opts, ctx):
            return ["nmap", "-sT", "-oX", "nmap.xml", target]

        def parse(self, folder, target):
            return ParseResult("ok", "stand-in")

    registry.register(Banner())
    yield
    registry._modules.pop("banner", None)


def headings(page: str) -> list[str]:
    """Each group's name: the heading above its sections, or its own title when it isn't split up."""
    return [re.search(r'class="(?:group-heading|svc-title)">([^<]+)<', g)[1]
            for g in page.split('<section class="panel-group"')[1:]]


def group(page: str, group_id: str) -> str:
    return page.split(f'data-group="{group_id}"', 1)[1].split('class="panel-group"', 1)[0]


def slow():
    os.environ["FAKE_DELAY"], os.environ["FAKE_LINES"] = "0.5", "4"


def fast():
    os.environ.pop("FAKE_DELAY", None)
    os.environ.pop("FAKE_LINES", None)


def test_form_offers_both_types_and_requires_one(client):
    page = client.get("/engagements/new").text
    assert 'name="kind" value="web" checked' in page and 'name="kind" value="infra"' in page
    assert "never guessed http:// or https:// versions" in page
    assert "Both" not in page
    res = client.post("/engagements", data={"name": "No type", "start_date": "2026-12-01", "end_date": "2026-12-05", "proxy": ""})
    assert res.status_code == 200 and "Choose the engagement type" in res.text
    res = client.post("/engagements", data={"name": "Bad type", "start_date": "2026-12-01",
                                            "end_date": "2026-12-05", "kind": "both"})
    assert "Choose the engagement type" in res.text


def test_web_engagement_shows_discovery_then_web(client, infra_module):
    eid = make_engagement(client, name="Web type")
    page = client.get(f"/engagements/{eid}").text
    assert headings(page) == ["Discovery", "Web"]
    assert 'data-module="nmap"' in group(page, "discovery") and 'data-module="httpx"' in group(page, "discovery")
    assert 'data-module="whatweb"' in group(page, "web") and 'data-module="nmap"' not in group(page, "web")
    assert 'data-module="banner"' not in page                     # infrastructure modules aren't offered
    assert "Web application" in page                              # type shown in the top bar
    # Web targets still come from the scope, as before
    assert "http://portal.example.test" in group(page, "web")


def test_server_refuses_modules_outside_the_type(client, infra_module):
    web = make_engagement(client, name="Refuse infra on web", scope="portal.example.test")
    res = client.post(f"/engagements/{web}/modules/banner/run", data={"target": "portal.example.test"})
    assert res.status_code == 400 and "isn't offered on Web application engagements" in res.json()["error"]
    preview = client.get(f"/engagements/{web}/modules/banner/preview", params={"target": "portal.example.test"})
    assert preview.status_code == 400

    infra = make_engagement(client, name="Infra allows it", scope="portal.example.test", kind="infra")
    res = client.post(f"/engagements/{infra}/modules/banner/run", data={"target": "portal.example.test"})
    assert res.status_code == 200
    assert wait_for(client, res.json()["job_id"]) == "finished"


def test_infra_engagement_before_nmap(client, infra_module):
    eid = make_engagement(client, name="Infra fresh", scope="portal.example.test\n192.0.2.20", kind="infra")
    page = client.get(f"/engagements/{eid}").text
    assert headings(page) == ["Discovery", "Infrastructure", "Web"]
    web = group(page, "web")
    assert "Run Nmap first. Web tools appear here once web services are found." in web
    assert 'class="panel"' not in web
    assert 'data-module="banner"' in group(page, "infra")
    assert "External infrastructure" in page
    # Nothing is guessed from in-scope hostnames or IPs
    for target in ("https://portal.example.test", "http://192.0.2.20", "https://192.0.2.20"):
        res = client.post(f"/engagements/{eid}/modules/whatweb/run", data={"target": target})
        assert res.status_code == 400
        assert res.json()["error"] == "No URLs in scope and no in-scope web services discovered yet. Run Nmap first."


def test_infra_offers_url_scope_entries_but_guesses_nothing(client):
    """A URL written into the scope is a web target on an infrastructure engagement too (it isn't a
    guess). http:// and https:// versions of in-scope hostnames and IPs are still never offered."""
    targets = "portal.example.test\n192.0.2.20\nhttps://shop.example.test/app"
    eid = make_engagement(client, name="Infra URL entry", scope=targets, kind="infra")
    page = client.get(f"/engagements/{eid}").text
    web = group(page, "web")
    assert "Run Nmap first" not in web
    whatweb = web.split('data-module="whatweb"', 1)[1].split('class="panel"', 1)[0]
    offered = re.findall(r'<option value="([^"]+)">', whatweb.split('class="target"', 1)[1].split("</select>", 1)[0])
    assert offered == ["https://shop.example.test/app"]
    for target in ("https://portal.example.test", "http://192.0.2.20"):
        res = client.post(f"/engagements/{eid}/modules/whatweb/run", data={"target": target})
        assert res.status_code == 400 and "isn't one of this module's in-scope targets" in res.json()["error"]
    res = client.post(f"/engagements/{eid}/modules/whatweb/run", data={"target": "https://shop.example.test/app"})
    assert res.status_code == 200
    assert wait_for(client, res.json()["job_id"]) == "finished"
    # After Nmap, the discovered services are added alongside the URL entry
    res = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "portal.example.test"}).json()
    assert wait_for(client, res["job_id"]) == "finished"
    web = group(client.get(f"/engagements/{eid}").text, "web")
    whatweb = web.split('data-module="whatweb"', 1)[1].split('class="panel"', 1)[0]
    offered = re.findall(r'<option value="([^"]+)">', whatweb.split('class="target"', 1)[1].split("</select>", 1)[0])
    assert offered == ["https://shop.example.test/app", "http://portal.example.test", "https://portal.example.test",
                       "https://portal.example.test:8443"]
    assert "192.0.2.20" not in web


def test_infra_web_targets_are_only_discovered_services(client):
    eid = make_engagement(client, name="Infra after nmap", scope="portal.example.test\n192.0.2.20", kind="infra")
    res = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "portal.example.test"}).json()
    assert wait_for(client, res["job_id"]) == "finished"
    page = client.get(f"/engagements/{eid}").text
    web = group(page, "web")
    assert "Run Nmap first" not in web
    whatweb = web.split('data-module="whatweb"', 1)[1].split('class="panel"', 1)[0]
    offered = re.findall(r'<option value="([^"]+)">', whatweb.split('class="target"', 1)[1].split("</select>", 1)[0])
    assert offered == ["http://portal.example.test", "https://portal.example.test", "https://portal.example.test:8443"]
    assert "192.0.2.20" not in web                                 # no guessed http(s):// of in-scope IPs
    testssl = web.split('data-module="testssl"', 1)[1].split('class="panel"', 1)[0]
    assert "https://portal.example.test:8443" in testssl and "http://portal.example.test<" not in testssl
    res = client.post(f"/engagements/{eid}/modules/whatweb/run", data={"target": "http://192.0.2.20"})
    assert res.status_code == 400 and "isn't one of this module's in-scope targets" in res.json()["error"]
    res = client.post(f"/engagements/{eid}/modules/whatweb/run", data={"target": "https://portal.example.test:8443"})
    assert res.status_code == 200
    assert wait_for(client, res.json()["job_id"]) == "finished"


def test_out_of_scope_web_services_get_their_own_message(client):
    from app.db import session_scope
    from app.models import Service
    eid = make_engagement(client, name="Infra out of scope", scope="portal.example.test", kind="infra")
    with session_scope() as session:
        session.add(Service(engagement_id=eid, job_id=0, host="other.example.test", port=80, name="http",
                            url="http://other.example.test", in_scope=False))
        session.commit()
    page = client.get(f"/engagements/{eid}").text
    assert "Nmap found web services, but none of them are in scope." in group(page, "web")


def test_changing_type_keeps_results_and_is_logged(client):
    eid = make_engagement(client, name="Switch type", scope="portal.example.test")
    res = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "portal.example.test"}).json()
    assert wait_for(client, res["job_id"]) == "finished"
    before = client.get(f"/engagements/{eid}").text
    findings_before = findings_text(client, eid).count('class="triage"')
    assert findings_before

    edit = client.get(f"/engagements/{eid}/edit").text
    assert 'value="web" checked' in edit and "only changes which tools are offered" in edit
    make_engagement_edit(client, eid, "infra")
    after = client.get(f"/engagements/{eid}").text
    assert headings(after) == ["Discovery", "Infrastructure", "Web"]
    assert findings_text(client, eid).count('class="triage"') == findings_before   # findings kept
    assert f'href="/jobs/{res["job_id"]}"' in client.get(f"/engagements/{eid}/jobs").text   # jobs kept
    assert "portal.example.test:8443" in services_text(client, eid)              # discovered services kept
    log = client.get(f"/engagements/{eid}/activity").text
    assert "engagement type changed" in log and "Web application to External infrastructure" in log

    make_engagement_edit(client, eid, "web")
    assert headings(client.get(f"/engagements/{eid}").text) == ["Discovery", "Web"]


def make_engagement_edit(client, eid, kind, scope="portal.example.test"):
    from datetime import date, timedelta
    today = date.today()
    res = client.post(f"/engagements/{eid}", data={
        "name": "Switch type", "client": "ACME", "start_date": (today - timedelta(days=1)).isoformat(),
        "end_date": (today + timedelta(days=3)).isoformat(), "scope": scope, "kind": kind},
        follow_redirects=False)
    assert res.status_code == 303, res.text


def test_queued_job_refused_at_start_after_type_change(client, infra_module):
    slow()
    try:
        eid = make_engagement(client, name="Switch type", scope="portal.example.test", kind="infra")
        first = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "portal.example.test"}).json()
        queued = client.post(f"/engagements/{eid}/modules/banner/run", data={"target": "portal.example.test"}).json()
        make_engagement_edit(client, eid, "web")
        wait_for(client, first["job_id"])
        assert wait_for(client, queued["job_id"]) == "failed"
        page = client.get(f"/jobs/{queued['job_id']}").text
        assert "Refused when the job was due to start: Banner grab isn&#39;t offered on Web application" in page
    finally:
        fast()


def test_queued_web_job_refused_when_its_target_is_no_longer_offered(client, monkeypatch):
    """A web job queued on a target guessed from an in-scope IP can't start once the engagement
    becomes infrastructure, where nothing is guessed."""
    # cap=1 so the second job stays queued (different host) and is refused when it's due to start.
    monkeypatch.setattr("app.config.settings.max_concurrent_jobs", 1)
    slow()
    try:
        targets = "portal.example.test\n192.0.2.20"
        eid = make_engagement(client, name="Switch type", scope=targets)
        first = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "portal.example.test"}).json()
        queued = client.post(f"/engagements/{eid}/modules/whatweb/run", data={"target": "http://192.0.2.20"}).json()
        make_engagement_edit(client, eid, "infra", scope=targets)
        wait_for(client, first["job_id"])
        assert wait_for(client, queued["job_id"]) == "failed"
        page = client.get(f"/jobs/{queued['job_id']}").text
        assert "is no longer one of WhatWeb" in page
    finally:
        fast()


def test_engagement_list_shows_type(client):
    make_engagement(client, name="Listed infra", kind="infra")
    page = client.get("/").text
    assert "· External infrastructure ·" in page or "External infrastructure ·" in page
