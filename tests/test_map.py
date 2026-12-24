"""The Map tab: what's drawn for each host and port (the drawing itself is plain SVG in app/static/map.js)."""
import os

import pytest
from fastapi.testclient import TestClient

from app.db import session_scope
from app.main import app
from app.models import Finding, Service
from app.views import finding_port, script_names, subnet_of
from test_app import make_engagement, wait_for


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def port_of(data, host, port, proto="tcp"):
    h = next(h for h in data["hosts"] if h["host"] == host)
    return next(p for p in h["ports"] if p["port"] == port and p["proto"] == proto)


def test_finding_port():
    def f(target, title=""):
        return Finding(engagement_id=1, job_id=1, module="x", target=target, title=title)
    assert finding_port(f("127.0.0.1:2222")) == ("127.0.0.1", 2222, "tcp")
    assert finding_port(f("https://portal.example.test")) == ("portal.example.test", 443, "tcp")
    assert finding_port(f("https://portal.example.test:8443/app")) == ("portal.example.test", 8443, "tcp")
    assert finding_port(f("127.0.0.1", "Anonymous FTP login allowed (2121/tcp)")) == ("127.0.0.1", 2121, "tcp")
    assert finding_port(f("portal.example.test (192.0.2.10)", "DNS recursion enabled (open resolver) (53/udp)")) \
        == ("portal.example.test", 53, "udp")
    assert finding_port(f("127.0.0.1", "SMB signing not required")) == ("127.0.0.1", None, "")


def test_subnets_and_scripts():
    assert subnet_of("203.0.113.20") == "203.0.113.0/24"
    assert subnet_of("2001:db8::5") == "2001:db8::/64"
    assert subnet_of("mail.acme-client.com") == "acme-client.com" and subnet_of("example.com") == "example.com"
    assert script_names("nginx\n\nScripts:\nhttp-title:\n  Portal\nssl-cert:\n  Subject: x") == ["http-title", "ssl-cert"]
    assert script_names("No service details") == []


def test_map_data_from_real_discovery(client):
    eid = make_engagement(client, name="Map data", scope="127.0.0.1", kind="infra")
    os.environ["FAKE_NMAP_FIXTURE"] = "nmap_infra.xml"
    try:
        wait_for(client, client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "127.0.0.1"}).json()["job_id"])
    finally:
        del os.environ["FAKE_NMAP_FIXTURE"]
    wait_for(client, client.post(f"/engagements/{eid}/modules/ssh-audit/run", data={"target": "127.0.0.1:2223"}).json()["job_id"])
    with session_scope() as session:
        # Out of scope (the scope was edited after scanning): left off the map
        session.add(Service(engagement_id=eid, job_id=0, host="198.51.100.7", port=22, name="ssh", method="probed"))
        # A UDP service with a finding, and a false positive that mustn't count
        session.add(Service(engagement_id=eid, job_id=0, host="127.0.0.1", port=53, protocol="udp", name="domain", method="probed"))
        session.add(Finding(engagement_id=eid, job_id=0, module="nmap-udp", target="127.0.0.1", severity="unrated",
                            title="DNS recursion enabled (open resolver) (53/udp)"))
        session.add(Finding(engagement_id=eid, job_id=0, module="nmap", target="127.0.0.1", severity="unrated",
                            title="Anonymous FTP login allowed (2525/tcp)", triage="false_positive"))
        session.commit()
    data = client.get(f"/engagements/{eid}/map.json").json()
    assert [h["host"] for h in data["hosts"]] == ["127.0.0.1"]
    weak = port_of(data, "127.0.0.1", 2223)
    assert weak["kind"] == "tool" and weak["issues"] == 4 and weak["product"].startswith("OpenSSH 9.6p1")
    assert weak["actions"][0][0] == "ssh-audit" and "tool=ssh-audit" in weak["actions"][0][1]
    guess = port_of(data, "127.0.0.1", 2465)
    assert guess["kind"] == "guess" and guess["guess"] and guess["actions"] == []
    assert port_of(data, "127.0.0.1", 2525)["issues"] == 0            # the false positive doesn't count
    dns = port_of(data, "127.0.0.1", 53, "udp")
    assert dns["issues"] == 1 and dns["kind"] == "tool"      # DNS (dnsrecon) tests UDP services too
    host = data["hosts"][0]
    assert host["issues"] == 5 and host["subnet"] == "127.0.0.0/24"
    assert port_of(data, "127.0.0.1", 2222)["services_link"].endswith(f"#svc-{port_of(data, '127.0.0.1', 2222)['id']}")


def test_map_page(client):
    eid = make_engagement(client, name="Map page", scope="portal.example.test", kind="infra")
    page = client.get(f"/engagements/{eid}/map").text
    assert 'class="tab active" href="/engagements/%d/map">Map</a>' % eid in page
    tabs = page.split('<nav class="tabbar"', 1)[1].split("</nav>", 1)[0]
    assert tabs.index(">Services") < tabs.index(">Map<") < tabs.index(">Findings")
    assert '<script type="application/json" id="map-data">{"hosts": []}</script>' in page
    assert 'data-proto="tcp"' in page and 'id="hide-guesses"' in page and 'id="issues-only"' in page
    assert "In scope only" not in page
    assert client.get("/static/map.js").status_code == 200
    wait_for(client, client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "portal.example.test"}).json()["job_id"])
    data = client.get(f"/engagements/{eid}/map.json").json()
    https = port_of(data, "portal.example.test", 443)
    assert https["kind"] == "web" and https["url"] == "https://portal.example.test"
    assert port_of(data, "portal.example.test", 22)["scripts"] == []
