"""Service-based targets, "Run on all" and the infrastructure modules, end to end through the app.

Discovery uses tests/fixtures/nmap_infra.xml: real Nmap -sV output for 127.0.0.1 with SSH on 2222
and 2223, SMTP on 2525, 2526 and 2587, and an implicit-TLS SMTP server on 2465 that Nmap didn't
identify (it named the port "lbm" from its table), so it must not be offered to the SMTP module.
"""
import os
import re

import pytest
from fastapi.testclient import TestClient

from app.db import session_scope
from app.main import app
from app.models import Service
from test_app import findings_text, make_engagement, wait_for


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def panel(page: str, key: str) -> str:
    """A panel by its key: the module id, or e.g. testssl:services for testssl.sh's TLS services panel."""
    return page.split(f'data-panel="{key}"', 1)[1].split('class="panel"', 1)[0]


def offered(page: str, module_id: str) -> list[str]:
    block = panel(page, module_id)
    if 'class="target"' not in block:
        return []
    return re.findall(r'<option value="([^"]+)">', block.split('class="target"', 1)[1].split("</select>", 1)[0])


def discover(client, eid, target="127.0.0.1", fixture="nmap_infra.xml"):
    os.environ["FAKE_NMAP_FIXTURE"] = fixture
    try:
        res = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": target}).json()
        assert wait_for(client, res["job_id"]) == "finished"
    finally:
        del os.environ["FAKE_NMAP_FIXTURE"]


def infra(client, name, scope="127.0.0.1"):
    return make_engagement(client, name=name, scope=scope, kind="infra")


def test_service_modules_before_nmap(client):
    eid = infra(client, "Infra no services")
    page = client.get(f"/engagements/{eid}").text
    infra_group = page.split('data-group="infra"', 1)[1].split('class="panel-group"', 1)[0]
    # Like the Web group, tools that test services wait for Nmap; Mail DNS records takes the scope's domains.
    assert "Run Nmap first. Infrastructure tools appear here once non-web services are found." in infra_group
    for module_id in ("ssh-audit", "smtp", "nuclei-network", "testssl"):   # testssl's TLS services panel too
        assert f'data-module="{module_id}"' not in infra_group
    assert 'data-module="mail-dns"' in infra_group
    assert "Add the mail domain" in infra_group     # 127.0.0.1 isn't a domain
    assert "svc-section" not in infra_group
    res = client.post(f"/engagements/{eid}/modules/ssh-audit/run", data={"target": "127.0.0.1:22"})
    assert res.status_code == 400 and "Run Nmap first" in res.json()["error"]


def test_services_offered_by_identified_name_only(client):
    eid = infra(client, "Infra services")
    discover(client, eid)
    page = client.get(f"/engagements/{eid}").text
    assert offered(page, "ssh-audit") == ["127.0.0.1:2222", "127.0.0.1:2223"]
    assert offered(page, "smtp") == ["127.0.0.1:2525", "127.0.0.1:2526", "127.0.0.1:2587"]   # not 2465 (lbm?)
    # testssl.sh gets the STARTTLS-capable SMTP services in a panel under Infrastructure. No web
    # services were found, so the Web group (with testssl.sh's web panel) still says to run Nmap.
    infra_group = page.split('data-group="infra"', 1)[1].split('class="panel-group"', 1)[0]
    tls_section = infra_group.split('data-section="tls"', 1)[1].split('data-section="', 1)[0]
    assert 'data-panel="testssl:services"' in tls_section     # in the TLS services section
    assert offered(page, "testssl:services") == ["127.0.0.1:2525", "127.0.0.1:2526", "127.0.0.1:2587"]
    assert "Run on all 3 discovered TLS services" in panel(page, "testssl:services")
    assert 'data-panel="testssl:web"' not in page
    assert "127.0.0.1:2222 · ssh OpenSSH 9.6p1 Ubuntu 3ubuntu13.20" in panel(page, "ssh-audit")
    # Any other port is refused, even on an in-scope host: the scope is never rescanned
    res = client.post(f"/engagements/{eid}/modules/ssh-audit/run", data={"target": "127.0.0.1:22"})
    assert res.status_code == 400 and "isn't one of this module's in-scope targets" in res.json()["error"]
    res = client.post(f"/engagements/{eid}/modules/smtp/run", data={"target": "127.0.0.1:2465"})
    assert res.status_code == 400
    preview = client.get(f"/engagements/{eid}/modules/testssl/preview", params={"target": "127.0.0.1:2587"}).json()
    assert preview["command"].endswith("--starttls smtp 127.0.0.1:2587")


def test_out_of_scope_services_not_offered(client):
    eid = infra(client, "Infra rescoped")
    discover(client, eid)
    assert 'data-module="ssh-audit"' in client.get(f"/engagements/{eid}").text
    client.post(f"/engagements/{eid}", data={
        "name": "Infra rescoped", "client": "ACME", "start_date": "2000-01-01", "end_date": "2999-01-01", "scope": "192.0.2.1", "kind": "infra"}, follow_redirects=False)
    page = client.get(f"/engagements/{eid}").text
    assert "Nmap found services, but none of them are in scope." in page
    assert 'data-module="ssh-audit"' not in page
    res = client.post(f"/engagements/{eid}/modules/ssh-audit/run", data={"target": "127.0.0.1:2222"})
    assert res.status_code == 400


def test_port_number_guesses_are_not_used(client):
    eid = infra(client, "Infra no -sV")
    with session_scope() as session:
        session.add(Service(engagement_id=eid, job_id=0, host="127.0.0.1", port=22, name="ssh", method="table"))
        session.commit()
    page = client.get(f"/engagements/{eid}").text
    assert 'data-panel="ssh-audit"' not in page and 'class="na-tool" data-module="ssh-audit"' in page
    assert "Nmap named 1 port(s) ssh from the port number only. Run Nmap with service detection on" \
        in page


def test_ssh_audit_job(client):
    eid = infra(client, "Infra ssh-audit")
    discover(client, eid)
    res = client.post(f"/engagements/{eid}/modules/ssh-audit/run", data={"target": "127.0.0.1:2223"}).json()
    assert wait_for(client, res["job_id"]) == "finished"   # exit code 3 means failures were found: completed
    job = client.get(f"/jobs/{res['job_id']}").text
    assert "OpenSSH_9.6p1: 3 fail and 7 warn note(s)" in job and "ssh-audit.out" in job
    assert "ssh-audit v0.0-fake" in client.get(f"/jobs/{res['job_id']}/files/versions.txt").text
    assert "ssh-audit FAIL: using broken SHA-1 hash algorithm" in findings_text(client, eid)


def test_ssh_audit_connection_error_fails_without_clean_result(client):
    eid = infra(client, "Infra ssh refused")
    discover(client, eid)
    os.environ["FAKE_SSH_AUDIT_FIXTURE"] = "ssh_audit_refused.out"
    try:
        res = client.post(f"/engagements/{eid}/modules/ssh-audit/run", data={"target": "127.0.0.1:2222"}).json()
        assert wait_for(client, res["job_id"]) == "failed"
    finally:
        del os.environ["FAKE_SSH_AUDIT_FIXTURE"]
    job = client.get(f"/jobs/{res['job_id']}").text
    assert "ssh-audit couldn&#39;t audit the target" in job


def test_smtp_job(client):
    eid = infra(client, "Infra smtp")
    discover(client, eid)
    preview = client.get(f"/engagements/{eid}/modules/smtp/preview", params={"target": "127.0.0.1:2525"}).json()
    assert "--script +smtp-commands,+smtp-open-relay " in preview["command"]
    res = client.post(f"/engagements/{eid}/modules/smtp/run", data={"target": "127.0.0.1:2525"}).json()
    assert wait_for(client, res["job_id"]) == "finished"
    assert "Open mail relay: 14 of 16 relay tests accepted" in findings_text(client, eid)
    page = client.get(f"/engagements/{eid}").text
    # The SMTP job's script scan doesn't replace the services Nmap discovered
    assert offered(page, "smtp") == ["127.0.0.1:2525", "127.0.0.1:2526", "127.0.0.1:2587"]


def test_mail_dns_job(client):
    eid = make_engagement(client, name="Infra mail DNS", scope="good.test\n192.0.2.1", kind="infra")
    page = client.get(f"/engagements/{eid}").text
    assert offered(page, "mail-dns") == ["good.test"]
    res = client.post(f"/engagements/{eid}/modules/mail-dns/run", data={"target": "good.test"}).json()
    assert wait_for(client, res["job_id"]) == "finished"
    job = client.get(f"/jobs/{res['job_id']}").text
    assert "2 MX; SPF -all; DMARC p=reject; DKIM selector(s) google" in job
    bad = client.post(f"/engagements/{eid}/modules/mail-dns/run", data={"target": "192.0.2.1"})
    assert bad.status_code == 400


def test_run_on_all_services(client):
    eid = infra(client, "Infra run all")
    discover(client, eid)
    page = client.get(f"/engagements/{eid}").text
    assert "Run on all 2 discovered SSH services" in panel(page, "ssh-audit")
    assert "Run on all 3 discovered SMTP services" in panel(page, "smtp")
    assert "Run on all" not in panel(page, "nmap")
    res = client.post(f"/engagements/{eid}/modules/ssh-audit/run-all",
                      data={"opt_rate": "run", "opt_timeout": "15", "expected_count": "2"})
    assert res.status_code == 200, res.text
    ids = res.json()["job_ids"]
    assert len(ids) == 2
    for job_id in ids:
        assert wait_for(client, job_id) == "finished"
    commands = [client.get(f"/jobs/{i}/files/command.txt").text.strip() for i in ids]
    assert commands == ["ssh-audit -j -t 15 -p 2222 127.0.0.1", "ssh-audit -j -t 15 -p 2223 127.0.0.1"]
    log = client.get(f"/engagements/{eid}/activity").text
    assert f"ssh-audit: 2 job(s) queued, one per SSH target (jobs #{ids[0]} to #{ids[1]})" in log


def test_run_on_all_uses_the_options_shown(client):
    eid = infra(client, "Infra run all options")
    discover(client, eid)
    res = client.post(f"/engagements/{eid}/modules/ssh-audit/run-all", data={"opt_rate": "run", "opt_timeout": "5"})
    ids = res.json()["job_ids"]
    for job_id in ids:
        wait_for(client, job_id)
        assert "--skip-rate-test" not in client.get(f"/jobs/{job_id}/files/command.txt").text


def test_run_on_all_is_next_to_run_and_on_the_section(client):
    eid = infra(client, "Infra run all row")
    discover(client, eid)
    page = client.get(f"/engagements/{eid}").text
    row = panel(page, "ssh-audit").split('class="tool-body"')[0]          # shown while the tool is closed
    assert ">Run on all 2</button>" in row and 'class="button run"' in row
    assert "1 tool can run on all" in page.split('data-live="run-all-remote">')[1].split("</div>")[0]
    assert page.split('data-live="run-all-group-discovery">')[1].startswith("</span>")
    assert 'id="run-all-dialog"' in page


def test_run_on_all_refusals(client):
    eid = infra(client, "Infra run all refusals")
    discover(client, eid)
    stale = client.post(f"/engagements/{eid}/modules/smtp/run-all", data={"expected_count": "2"})
    assert stale.status_code == 409 and "changed (now 3)" in stale.json()["error"]
    # The same number of services, but not the ones the confirmation listed
    swapped = client.post(f"/engagements/{eid}/modules/smtp/run-all", data={
        "expected_count": "3", "expected_targets": "127.0.0.1:25\n127.0.0.1:26\n127.0.0.1:27"})
    assert swapped.status_code == 409 and "Reload the page" in swapped.json()["error"]
    assert client.post(f"/engagements/{eid}/modules/nmap/run-all", data={}).status_code == 400
    bad = client.post(f"/engagements/{eid}/modules/smtp/run-all", data={"opt_checks": "everything"})
    assert bad.status_code == 400 and "Nothing was queued" in bad.json()["error"]
    jobs = client.get(f"/engagements/{eid}/status").json()
    assert not jobs["queued"]
    web = make_engagement(client, name="Web run all", scope="portal.example.test")
    assert client.post(f"/engagements/{web}/modules/whatweb/run-all", data={}).status_code == 400


def test_web_tools_run_on_ticked_sites_on_infra(client):
    eid = infra(client, "Infra web run all", scope="portal.example.test")
    discover(client, eid, target="portal.example.test", fixture="nmap.xml")
    page = client.get(f"/engagements/{eid}").text
    # The same list of sites and stages as web engagements, instead of "Run on all"
    assert 'id="sites"' in page and 'data-section="web-fingerprint"' in page
    assert "Run on all" not in panel(page, "whatweb") and 'class="button run-sites"' in panel(page, "whatweb")
    # testssl.sh's Web panel has the two HTTPS services; its TLS panel has none (SSH isn't TLS)
    https = ["https://portal.example.test", "https://portal.example.test:8443"]
    assert offered(page, "testssl:web") == https
    assert 'data-panel="testssl:services"' not in page and "No TLS services discovered yet" in page
    sites = offered(page, "whatweb")
    assert len(sites) == 3
    res = client.post(f"/engagements/{eid}/modules/whatweb/run-all", data={"targets": "\n".join(sites)}).json()
    assert len(res["job_ids"]) == 3
    for job_id in res["job_ids"]:
        assert wait_for(client, job_id) == "finished"
    res = client.post(f"/engagements/{eid}/modules/testssl/run-all", data={"subset": "web", "targets": https[1]})
    assert res.status_code == 200 and len(res.json()["job_ids"]) == 1
    assert wait_for(client, res.json()["job_ids"][0]) == "finished"
    # Only web targets can be ticked, and only for web tools
    for module, target, code in (("testssl", "portal.example.test:22", 409), ("whatweb", "https://other.example.test", 409),
                                 ("ssh-audit", "portal.example.test:22", 400), ("whatweb", "", 400)):
        assert client.post(f"/engagements/{eid}/modules/{module}/run-all", data={"targets": target}).status_code == code
    wrong = client.post(f"/engagements/{eid}/modules/testssl/run-all", data={"subset": "everything"})
    assert wrong.status_code == 400
