"""The Web group on web engagements, split into sections by kind of test, with progress."""
import re

import pytest
from fastapi.testclient import TestClient

from app.db import session_scope
from app.main import app
from app.models import Job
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
    return make_engagement(client, name="Web sections", prod="", nonprod="a.example.test\nb.example.test")


def web_group(page: str) -> str:
    return page.split('data-group="web"', 1)[1].split('<section class="panel-group"', 1)[0]


def section(page: str, family: str) -> str:
    return web_group(page).split(f'data-section="web-{family}"', 1)[1].split('data-section="', 1)[0]


def live(page: str, key: str) -> str:
    return page.split(f'data-live="{key}">', 1)[1].split("</span></span>", 1)[0]


def finished(eid: int, module: str, target: str) -> None:
    with session_scope() as session:
        session.add(Job(engagement_id=eid, module=module, target=target, status="finished"))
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
    for pill in ("a.example.test", "http://a.example.test", "b.example.test", "http://b.example.test"):
        assert f'mono">{pill}</span>' in fp
    for name in ("katana", "feroxbuster", "ffuf"):
        assert f'data-module="{name}"' in section(page, "crawl")
    assert 'data-module="shcheck"' in section(page, "headers") and 'data-module="testssl"' in section(page, "headers")
    assert 'data-module="webcheck"' in section(page, "headers") and "Headers, cookies and TLS" in page
    assert 'data-module="nikto"' in section(page, "vuln") and 'data-module="nuclei"' in section(page, "vuln")
    assert "Not run yet" in live(page, "badge-web-fingerprint")
    assert "4 web targets in scope." in page and "<strong>0 of 38</strong> tool runs done" in page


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
    assert "<strong>6 of 38</strong>" in page
    for target in ALL[1:]:
        finished(site, "whatweb", target)
    page = client.get(f"/engagements/{site}").text
    assert 'pill-ok">✓ 2 of 2 tools run' in live(page, "badge-web-fingerprint")


def test_cms_section_names_what_was_detected(client, monkeypatch):
    eid = make_engagement(client, name="Web sections CMS", prod="", nonprod="blog.example.test")
    monkeypatch.setenv("FAKE_WHATWEB_FIXTURE", "whatweb_wordpress.json")
    _, status = run(client, eid, "whatweb", "https://blog.example.test")
    assert status == "finished"
    page = client.get(f"/engagements/{eid}").text
    cms = section(page, "cms")
    assert "Detected: WordPress (WhatWeb)" in cms and 'mono">blog.example.test/wp</span>' in cms and 'data-module="wpscan"' in cms
    assert "Not detected (2)" in cms and 'data-undetected="joomscan"' in cms
    assert "Not run yet" in live(page, "badge-web-cms")
    # The CMS's own targets aren't counted as more web targets in scope.
    assert "web target in scope." in page or "web targets in scope." in page


def test_infrastructure_engagements_unchanged(client):
    eid = make_engagement(client, name="Web sections infra", prod="", nonprod="127.0.0.1", kind="infra")
    page = client.get(f"/engagements/{eid}").text
    assert 'data-section="web-' not in page
