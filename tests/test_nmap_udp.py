"""Nmap UDP and raw socket access (nmap's capabilities), for SYN and UDP scans.

tests/fixtures/nmap_udp.xml and nmap_udp_none.xml are real Nmap 7.94 output, captured as a normal
user with nmap given the capabilities (setcap) and run with --privileged, against 127.0.0.1: a UDP
service that answers (5353), one that never replies (9161, open|filtered) and closed ports.
"""
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import modules.nmap as nmap_mod
from app import toolcheck
from app.main import app
from modules.base import Context
from modules.nmap import module as nmap
from modules.nmap_udp import COMMON_UDP, module as nmap_udp
from test_app import findings_text, make_engagement, services_text, wait_for

FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def no_caps(monkeypatch):
    """A normal user whose nmap has no capabilities and no sudo access."""
    monkeypatch.setattr(nmap_mod, "raw_sockets_available", lambda: False)
    monkeypatch.setattr(nmap_mod, "sudo_nmap_available", lambda: False)
    monkeypatch.setattr(nmap_mod, "nmap_needs_sudo", lambda: False)
    monkeypatch.setattr("modules.nmap_udp.raw_sockets_available", lambda: False)
    monkeypatch.setattr("modules.nmap_udp.sudo_nmap_available", lambda: False)
    monkeypatch.setattr("modules.nmap_udp.nmap_needs_sudo", lambda: False)


@pytest.fixture
def with_caps(monkeypatch):
    """nmap has its capabilities. Tests run as whoever runs them, with a stand-in nmap that has none,
    so a test that needs a UDP job to run says so here rather than relying on running as root."""
    monkeypatch.setattr(nmap_mod, "raw_sockets_available", lambda: True)
    monkeypatch.setattr(nmap_mod, "nmap_needs_sudo", lambda: False)
    monkeypatch.setattr("modules.nmap_udp.raw_sockets_available", lambda: True)
    monkeypatch.setattr("modules.nmap_udp.nmap_needs_sudo", lambda: False)


@pytest.fixture
def normal_user(monkeypatch):
    monkeypatch.setattr(toolcheck.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(nmap_mod.os, "geteuid", lambda: 1000)
    nmap_mod.clear_raw_cache()
    nmap_mod.clear_sudo_cache()
    yield
    nmap_mod.clear_raw_cache()
    nmap_mod.clear_sudo_cache()


def test_udp_command(with_caps):
    prod = nmap_udp.resolve_options({}, production=True)
    assert nmap_udp.build_command("192.0.2.5", prod, Context()) == [
        "nmap", "-sU", "--privileged", "-Pn", "-sV", "--version-light", "-sC", "-T2", "--top-ports", "20", "--open",
        "-oX", "nmap-udp.xml", "-oN", "nmap-udp.txt", "192.0.2.5"]
    opts = nmap_udp.resolve_options({"ports": "common", "version": "off", "scripts": "off"}, production=False)
    cmd = nmap_udp.build_command("192.0.2.5", opts, Context())
    assert "-T3" in cmd and "-sV" not in cmd and "-sC" not in cmd and cmd[cmd.index("-p") + 1] == COMMON_UDP
    assert "all" not in {c.value for c in nmap_udp.options()[0].choices}      # no "all ports" for UDP


def test_syn_scan_adds_privileged(with_caps):
    opts = nmap.resolve_options({"scan": "sS"}, production=False)
    assert nmap.build_command("h", opts, Context())[:3] == ["nmap", "-sS", "--privileged"]
    opts = nmap.resolve_options({}, production=False)
    assert "--privileged" not in nmap.build_command("h", opts, Context())


def test_udp_parse_keeps_no_response_ports_out_of_services(tmp_path):
    shutil.copy(FIXTURES / "nmap_udp.xml", tmp_path / "nmap-udp.xml")
    r = nmap_udp.parse(tmp_path, "127.0.0.1")
    assert r.status == "ok" and r.summary == "1 host(s) up, 1 open port(s), 0 web service(s), 1 open|filtered (no response)"
    assert [(s.port, s.protocol, s.name) for s in r.services] == [(5353, "udp", "zeroconf")]
    silent = next(f for f in r.findings if "open|filtered" in f.title)
    assert "127.0.0.1 9161/udp (often apani2)" in silent.detail and silent.raw_file == "nmap-udp.txt"
    assert any(f.title == "Open port 5353/udp: zeroconf" for f in r.findings)


def test_udp_parse_all_closed_and_broken(tmp_path):
    shutil.copy(FIXTURES / "nmap_udp_none.xml", tmp_path / "nmap-udp.xml")
    r = nmap_udp.parse(tmp_path, "127.0.0.1")
    assert r.status == "ok" and r.summary == "1 host(s) up, 0 open port(s), 0 web service(s)"
    (tmp_path / "nmap-udp.xml").write_text((FIXTURES / "nmap_udp.xml").read_text()[:400])
    with pytest.raises(Exception, match="nmap-udp.xml"):
        nmap_udp.parse(tmp_path, "127.0.0.1")


def test_raw_socket_detection(monkeypatch, normal_user, tmp_path):
    getcap = tmp_path / "getcap"
    monkeypatch.setattr(nmap_mod.shutil, "which", lambda name: str(getcap) if name == "getcap" else "/usr/bin/nmap")
    monkeypatch.setattr(nmap_mod.os.path, "realpath", lambda p: p)
    getcap.write_text("#!/bin/sh\necho '/usr/bin/nmap cap_net_bind_service,cap_net_admin,cap_net_raw=eip'\n")
    getcap.chmod(0o755)
    assert nmap_mod.raw_sockets_available()
    nmap_mod.clear_raw_cache()
    getcap.write_text("#!/bin/sh\nexit 0\n")    # no capabilities: getcap prints nothing
    assert not nmap_mod.raw_sockets_available()


def test_udp_offered_on_infra_only(client):
    web = make_engagement(client, name="Web no UDP", prod="portal.example.test")
    assert 'data-panel="nmap-udp"' not in client.get(f"/engagements/{web}").text
    res = client.post(f"/engagements/{web}/modules/nmap-udp/run", data={"target": "portal.example.test"})
    assert res.status_code == 400 and "isn't offered on Web application engagements" in res.json()["error"]
    infra = make_engagement(client, name="Infra UDP", nonprod="127.0.0.1", prod="", kind="infra")
    page = client.get(f"/engagements/{infra}").text
    discovery = page.split('data-group="discovery"', 1)[1].split('class="panel-group"', 1)[0]
    assert discovery.index('data-panel="nmap"') < discovery.index('data-panel="nmap-udp"') < discovery.index('data-panel="httpx"')


def test_udp_job_records_udp_services(client, with_caps):
    eid = make_engagement(client, name="Infra UDP job", nonprod="127.0.0.1", prod="", kind="infra")
    res = client.post(f"/engagements/{eid}/modules/nmap-udp/run", data={"target": "127.0.0.1"}).json()
    assert wait_for(client, res["job_id"]) == "finished"
    page = client.get(f"/engagements/{eid}").text
    services = services_text(client, eid)
    assert "5353/udp" in services and "9161/udp" not in services
    page = findings_text(client, eid)
    assert "1 port(s) didn&#39;t answer (open|filtered)" in page
    assert "nmap-udp.xml" in client.get(f"/jobs/{res['job_id']}").text


def test_udp_and_syn_blocked_without_capabilities(client, no_caps):
    eid = make_engagement(client, name="Infra no caps", nonprod="127.0.0.1", prod="", kind="infra")
    page = client.get(f"/engagements/{eid}").text
    udp = page.split('data-panel="nmap-udp"', 1)[1].split('class="card panel"', 1)[0]
    assert "A UDP scan needs raw socket access" in udp and "Tool check page" in udp
    assert 'disabled title="A UDP scan' in udp
    res = client.post(f"/engagements/{eid}/modules/nmap-udp/run", data={"target": "127.0.0.1"})
    assert res.status_code == 400 and "needs raw socket access" in res.json()["error"]
    syn = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "127.0.0.1", "opt_scan": "sS"})
    assert syn.status_code == 400 and "A SYN scan needs raw socket access" in syn.json()["error"]
    ok = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "127.0.0.1", "opt_scan": "sT"})
    assert ok.status_code == 200
    wait_for(client, ok.json()["job_id"])


def test_tool_check_offers_set_capabilities(client, no_caps, normal_user, monkeypatch):
    monkeypatch.setattr(toolcheck, "raw_sockets_available", lambda: False)
    monkeypatch.setattr(toolcheck, "sudo_nmap_available", lambda: False)
    page = client.get("/tools?refresh=1").text
    assert "Nmap SYN and UDP scans" in page and "has no raw socket capabilities" in page
    assert 'action="/tools/install/nmap-capabilities"' in page and ">Set capabilities</button>" in page
    assert toolcheck.install_commands("nmap-capabilities") == [
        ["sudo", "-n", toolcheck.setcap_command()[0], "cap_net_raw,cap_net_admin,cap_net_bind_service+eip",
         toolcheck.nmap_path()]]
    # Without the sudo rule: the exact command to run instead
    monkeypatch.setenv("FAKE_SUDO_DENY", "1")
    page = client.get("/tools").text
    assert "Run this in a terminal:" in page and "sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip" in page


def test_set_capabilities_runs_one_fixed_command(client, normal_user, monkeypatch, tmp_path):
    calls = tmp_path / "setcap-calls"
    fake = tmp_path / "setcap"
    fake.write_text(f"#!/bin/sh\necho \"$@\" >> {calls}\n")
    fake.chmod(0o755)
    monkeypatch.setattr(toolcheck, "setcap_command", lambda: [str(fake), nmap_mod.CAPABILITIES, "/usr/bin/nmap"])
    client.post("/tools/install/nmap-capabilities")
    from test_app import wait_for_install
    assert wait_for_install() == "done"
    assert calls.read_text().strip() == "cap_net_raw,cap_net_admin,cap_net_bind_service+eip /usr/bin/nmap"
    assert "Setting nmap&#39;s capabilities" in client.get("/tools").text
    assert "nmap capabilities set" in client.get("/activity").text
