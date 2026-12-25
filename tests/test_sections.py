"""The Infrastructure group on infrastructure engagements, split into sections by kind of service.

Discovery uses tests/fixtures/nmap_infra.xml (SSH on 2222 and 2223; SMTP on 2525, 2526 and 2587;
an unidentified "lbm" service on 2465)."""
import re

import pytest
from fastapi.testclient import TestClient

from app.db import session_scope
from app.main import app
from app.models import Service
from app.sections import FAMILIES, family_of
from app.registry import all_modules
from test_app import make_engagement, wait_for
from test_infra_app import discover, infra


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def infra_group(page: str) -> str:
    return page.split('data-group="infra"', 1)[1].split('<section class="panel-group"', 1)[0]


def section(page: str, family: str) -> str:
    group = infra_group(page)
    return group.split(f'data-section="{family}"', 1)[1].split('data-section="', 1)[0]


def section_ids(page: str) -> list[str]:
    return re.findall(r'data-section="([a-z]+)"', infra_group(page))


def test_every_infrastructure_tool_has_a_section():
    known = {f.id for f in FAMILIES} | {"sweep"}     # sweep: the Nuclei (network) panel above the sections
    for module in all_modules():
        if module.group == "infra" or module.id == "testssl":
            assert module.family in known, f"{module.id} has no section"
    assert family_of(next(m for m in all_modules() if m.id == "ssh-audit")).label == "Remote access"


def test_before_nmap_the_group_waits(client):
    eid = infra(client, "Sections before Nmap")
    page = client.get(f"/engagements/{eid}").text
    group = infra_group(page)
    assert "Run Nmap first. Infrastructure tools appear here once non-web services are found." in group
    assert "svc-section" not in group and 'data-module="mail-dns"' in group
    discover(client, eid)
    group = infra_group(client.get(f"/engagements/{eid}").text)
    assert "Run Nmap first" not in group and "svc-section" in group


def test_sections_follow_what_nmap_found(client):
    eid = infra(client, "Sections after Nmap")
    discover(client, eid)
    page = client.get(f"/engagements/{eid}").text
    group = infra_group(page)
    assert 'data-anything-found="1"' in group and "svc-hide-missing" in group
    # Found first: remote access (SSH), mail (SMTP), TLS (STARTTLS SMTP)
    assert section_ids(page)[:3] == ["remote", "mail", "tls"]
    remote = section(page, "remote")
    assert 'data-found="1"' in remote and "2 services on 1 host" in remote
    assert "2222/tcp ssh" in remote and "2223/tcp ssh" in remote
    assert 'data-panel="ssh-audit"' in remote
    mail = section(page, "mail")
    assert 'data-panel="smtp"' in mail
    # Tools with nothing to test are listed on one line, with the reason, and don't count towards progress
    # Mail DNS records (needs a domain) and IMAP/POP3 (no imap/pop3 service here) have nothing to test.
    assert "Not applicable (2)" in mail and 'data-module="mail-dns"' in mail and 'data-panel="mail-dns"' not in mail
    assert "Not applicable (4)" in remote and "Nmap hasn&#39;t identified an in-scope RDP service" in remote
    assert "2525/tcp smtp" in mail and "2587/tcp smtp" in mail and "3 services on 1 host" in mail
    assert 'data-panel="testssl:services"' in section(page, "tls")
    # Each section reports progress; nothing has run yet
    assert "Not run yet" in remote and "not run" in remote
    assert "Nmap found 3 kinds of service." in group and "<strong>0 of 4</strong> applicable tools run" in group
    # Kinds of service Nmap didn't find are summarised, with a hint for UDP ones
    assert "Not found by Nmap" in group and "Databases" in group
    assert "Management (SNMP, IPMI, SNMP community sweep, NetExec WinRM): run Nmap UDP" in group


def test_progress_badges_after_jobs(client):
    eid = infra(client, "Sections progress")
    discover(client, eid)
    job = client.post(f"/engagements/{eid}/modules/ssh-audit/run", data={"target": "127.0.0.1:2222"}).json()["job_id"]
    assert wait_for(client, job) == "finished"
    page = client.get(f"/engagements/{eid}").text
    remote = section(page, "remote")
    assert "✓ run on 1 of 2" in remote          # the panel: one of its two targets done
    assert "✓ 1 of 1 tool run" in remote           # the section: the only tool with something to test has run
    assert 'data-live="badge-remote"' in remote and 'data-live="status-ssh-audit"' in remote
    assert "<strong>1 of 4</strong> applicable tools run" in infra_group(page)


def test_found_services_without_a_tool_get_a_section(client):
    eid = infra(client, "Sections without tools")
    discover(client, eid)
    with session_scope() as session:
        session.add(Service(engagement_id=eid, job_id=0, host="127.0.0.1", port=3306, name="mysql",
                            product="MySQL", version="8.0.36", method="probed", in_scope=True))
        session.add(Service(engagement_id=eid, job_id=0, host="127.0.0.1", port=161, protocol="udp", name="snmp",
                            method="probed", in_scope=True))
        session.add(Service(engagement_id=eid, job_id=0, host="10.9.9.9", port=5432, name="postgresql",
                            method="probed"))                           # out of scope: not counted
        session.commit()
    page = client.get(f"/engagements/{eid}").text
    databases = section(page, "databases")
    assert "1 service on 1 host" in databases and "3306/tcp mysql" in databases and "5432" not in databases
    assert "Open to the internet" in databases
    assert 'data-panel="mysql"' in databases and 'data-panel="redis"' not in databases
    assert "161/udp snmp" in section(page, "management")
    assert "Databases" not in infra_group(page).split("Not found by Nmap", 1)[1]


def test_web_engagements_get_web_sections(client):
    eid = make_engagement(client, name="Sections web", scope="127.0.0.1")
    page = client.get(f"/engagements/{eid}").text
    # The Web group is in sections by kind of test; no infrastructure sections on a web engagement.
    for sid in ("web-fingerprint", "web-crawl", "web-headers", "web-vuln", "web-cms"):
        assert f'data-section="{sid}"' in page
    assert 'data-section="remote"' not in page and "web-sections" in page
