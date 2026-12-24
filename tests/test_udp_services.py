"""UDP services: from Nmap UDP to the tools that test them. Samples were captured from real tools (Nmap, ike-scan
against strongSwan, dnsrecon and dig against BIND), except snmp_check*.out and ike_refused.out, which follow the
tools' documented output, and ipmi.xml, a real Nmap scan of a simulated BMC."""
import re
import shutil

import pytest
from sqlmodel import select

from app.db import session_scope
from app.models import Job, ScopeEntry
from modules import nmap as nmap_mod
from modules.base import Context
from modules.dns import module as dns
from modules.ikescan import module as ikescan
from modules.ikescan import transforms
from modules.ipmi import module as ipmi
from modules.ntp import module as ntp
from modules.snmp import module as snmp
from tests.test_app import client, make_engagement, wait_for  # noqa: F401
from tests.test_nmap_udp import with_caps  # noqa: F401
from tests.conftest import FIXTURES

TOOLS = {"snmp": 161, "ntp": 123, "ipmi": 623, "ikescan": 500, "dnsrecon": 53}


@pytest.fixture
def scanned(client, with_caps, monkeypatch):
    """An engagement where Nmap UDP has found DNS, NTP, SNMP, IKE and IPMI on 127.0.0.1."""
    monkeypatch.delenv("FAKE_NMAP_FIXTURE", raising=False)
    monkeypatch.setenv("FAKE_NMAP_UDP_FIXTURE", "nmap_udp_services.xml")
    eid = make_engagement(client, name="UDP services", scope="127.0.0.1\nwww.example.test\nexample.test", kind="infra")
    res = client.post(f"/engagements/{eid}/modules/nmap-udp/run", data={"target": "127.0.0.1"})
    wait_for(client, res.json()["job_id"])
    return eid


def preview(client, eid, tool, **params):
    return client.get(f"/engagements/{eid}/modules/{tool}/preview", params=params).json()


def test_udp_services_are_offered_to_their_tools(client, scanned):
    page = client.get(f"/engagements/{scanned}").text
    for tool, port in TOOLS.items():
        assert f'id="panel-{tool}"' in page, tool
        assert preview(client, scanned, tool)["target"] == f"127.0.0.1:{port}"
    # Tools for TCP services aren't offered them
    assert "error" in preview(client, scanned, "ssh-audit") and "error" in preview(client, scanned, "nuclei-network")
    services = client.get(f"/engagements/{scanned}/services").text
    for tool in TOOLS:
        assert f"tool={tool}&amp;target=" in services or f"tool={tool}&target=" in services, tool


def test_udp_tools_run_and_their_findings_land_on_the_udp_port(client, scanned):
    for tool, port in TOOLS.items():
        res = client.post(f"/engagements/{scanned}/modules/{tool}/run", data={"target": f"127.0.0.1:{port}"})
        assert res.status_code == 200, res.text
        assert wait_for(client, res.json()["job_id"]) == "finished", tool
        with session_scope() as session:
            job = session.get(Job, res.json()["job_id"])
            assert job.parse_status == "ok", (tool, job.summary)
    ports = {p["port"]: p for h in client.get(f"/engagements/{scanned}/map.json").json()["hosts"] for p in h["ports"]}
    assert ports[161]["proto"] == "udp" and ports[161]["issues"] == 1 and ports[161]["actions"]
    assert ports[623]["issues"] == 1


def test_a_domain_that_leaves_the_scope_is_refused(client, scanned):
    from app.core import queued_job_check
    from app.main import get_engagement
    first = preview(client, scanned, "dnsrecon")
    assert first["command"].startswith("dnsrecon -d example.test -n 127.0.0.1 -t std")     # the shortest name
    assert first["options"]["domain"] == "example.test"
    assert "-d www.example.test" in preview(client, scanned, "dnsrecon", target="127.0.0.1:53",
                                            opt_domain="www.example.test")["command"]
    assert "error" in preview(client, scanned, "dnsrecon", target="127.0.0.1:53", opt_domain="other.test")
    for checks in ("std", "axfr"):
        command = preview(client, scanned, "dnsrecon", target="127.0.0.1:53", opt_checks=checks)["command"].split()
        with session_scope() as session:
            engagement = get_engagement(session, scanned)
            assert queued_job_check(session, engagement, dns, "127.0.0.1:53", command) == ""
            for entry in session.exec(select(ScopeEntry).where(ScopeEntry.engagement_id == scanned,
                                                               ScopeEntry.value == "example.test")):
                entry.value = "moved.test"
                session.add(entry)
            session.flush()
            assert "Not in scope" in queued_job_check(session, engagement, dns, "127.0.0.1:53", command)
            session.rollback()


def test_dns_needs_a_hostname_in_scope(client, with_caps, monkeypatch):
    monkeypatch.setenv("FAKE_NMAP_UDP_FIXTURE", "nmap_udp_services.xml")
    monkeypatch.delenv("FAKE_NMAP_FIXTURE", raising=False)
    eid = make_engagement(client, name="No domain", scope="127.0.0.1", kind="infra")
    res = client.post(f"/engagements/{eid}/modules/nmap-udp/run", data={"target": "127.0.0.1"})
    wait_for(client, res.json()["job_id"])
    assert "Add the domain to test" in " ".join(preview(client, eid, "dnsrecon")["blocked"])
    assert "Add the domain to test" in client.get(f"/engagements/{eid}").text
    refused = client.post(f"/engagements/{eid}/modules/dnsrecon/run", data={"target": "127.0.0.1:53"})
    assert refused.status_code == 400


def test_udp_scans_never_need_root(monkeypatch):
    for module, target in ((ntp, "192.0.2.1:123"), (ipmi, "192.0.2.1:623")):
        opts = module.resolve_options({})
        monkeypatch.setattr(nmap_mod, "nmap_needs_sudo", lambda: False)
        assert module.build_command(target, opts, Context())[:3] == ["nmap", "-sU", "--privileged"]
        monkeypatch.setattr(nmap_mod, "nmap_needs_sudo", lambda: True)
        assert module.build_command(target, opts, Context())[:4] == ["sudo", "-n", "nmap", "-sU"]
        monkeypatch.setattr(nmap_mod, "raw_sockets_available", lambda: False)
        monkeypatch.setattr(nmap_mod, "sudo_nmap_available", lambda: False)
        assert "raw socket" in module.blocked(opts)[0]
        monkeypatch.undo()


def test_ike_command():
    cmd = ikescan.build_command("192.0.2.1:500", ikescan.resolve_options({}), Context())
    assert cmd[:3] == ["ike-scan", "-M", "--sport=0"] and cmd[-1] == "192.0.2.1"      # port 500 needs root
    assert "--trans=(1=7,14=256,2=4,3=1,4=14)" in cmd and "-A" not in cmd
    aggressive = ikescan.build_command("192.0.2.1:4500", ikescan.resolve_options({"checks": "aggressive"}), Context())
    assert "-A" in aggressive and "--id=vpntest" in aggressive and "--dport=4500" in aggressive
    assert {t[-3:] for t in transforms(True)} == {"4=2"}            # one group for all of them


def parse(module, tmp_path, fixture, name, target, command=""):
    shutil.copy(FIXTURES / fixture, tmp_path / name)
    (tmp_path / "command.txt").write_text(command)
    return module.parse(tmp_path, target)


def test_ike_results(tmp_path):
    def run(fixture):
        result = parse(ikescan, tmp_path, fixture, "ike-scan.out", "127.0.0.1:500")
        return result, [f.title for f in result.findings]
    main, titles = run("ike_main.out")
    assert "IKE VPN endpoint detected" in titles and "IKE aggressive mode supported" not in titles
    aggressive, titles = run("ike_aggressive.out")
    assert "IKE aggressive mode supported" in titles
    refused, titles = run("ike_refused.out")
    assert refused.status == "ok" and titles == ["IKE VPN endpoint detected"] and "NO-PROPOSAL-CHOSEN" in refused.summary
    none, titles = run("ike_none.out")
    assert none.status == "empty" and not titles


def test_snmp_results(tmp_path):
    ok = parse(snmp, tmp_path, "snmp_check.out", "snmp-check.out", "127.0.0.1:161", "snmp-check -c public -v 2c 127.0.0.1")
    titles = [f.title for f in ok.findings]
    assert 'SNMP default community string "public" accepted' in titles and "SNMP system information" in titles
    assert any(t.startswith("SNMP Running processes") for t in titles)
    # A timeout must never look like an accepted community string
    down = parse(snmp, tmp_path, "snmp_check_timeout.out", "snmp-check.out", "127.0.0.1:161", "snmp-check -c public 127.0.0.1")
    assert down.status == "empty" and not down.findings


def test_dns_results(tmp_path):
    records = parse(dns, tmp_path, "dnsrecon.json", "dnsrecon.json", "127.0.0.1:53")
    assert records.summary == "5 records (4 types)"          # the scan's own entry isn't a record
    (tmp_path / "dnsrecon.json").unlink()
    axfr = "dig @127.0.0.1 +nocmd +time=10 +tries=1 example.test AXFR"
    allowed = parse(dns, tmp_path, "dig_axfr.txt", "dnsrecon.out", "127.0.0.1:53", axfr)
    assert allowed.findings[0].severity == "high" and "mail.example.test" in allowed.findings[0].detail
    refused = parse(dns, tmp_path, "dig_axfr_refused.txt", "dnsrecon.out", "127.0.0.1:53", axfr)
    assert refused.status == "ok" and refused.summary == "Zone transfer refused" and not refused.findings
    down = parse(dns, tmp_path, "dig_axfr_down.txt", "dnsrecon.out", "127.0.0.1:53", axfr)
    assert down.status == "empty" and "Nothing was tested" in down.summary


def test_ipmi_and_ntp_results(tmp_path):
    result = parse(ipmi, tmp_path, "ipmi.xml", "ipmi.xml", "127.0.0.1:623")
    assert [f.title for f in result.findings] == ["IPMI/BMC service exposed", "IPMI 2.0 supported"]
    silent = re.sub(r"<script id=\"ipmi-version\".*?</script>|<script id=\"ipmi[^>]*/>", "", (FIXTURES / "ipmi.xml").read_text(), flags=re.S)
    (tmp_path / "ipmi.xml").write_text(silent.replace('state="open" reason="udp-response"', 'state="open|filtered" reason="no-response"'))
    quiet = ipmi.parse(tmp_path, "127.0.0.1:623")
    assert quiet.status == "empty" and not quiet.findings
    assert parse(ntp, tmp_path, "ntp.xml", "ntp.xml", "127.0.0.1:123").findings[0].title == "NTP server info"
