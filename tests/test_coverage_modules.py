"""Commands, parsers and offering for the modules added to close the coverage gaps from the review:
container/orchestration APIs, Oracle, Cassandra, IMAP/POP3, SSL-VPN appliances, SNMP community/v3,
and the misc UDP/RPC services (TFTP, NetBIOS-NS, mDNS, rpcbind).

As with the other infra modules whose servers couldn't be stood up in the test environment, the Nmap
XML here is synthetic — built to the shape real Nmap emits, following each script's documented NSE
output. Each sample says what it represents.
"""
import pytest

from modules.base import Context
from modules.cassandra import module as cassandra
from modules.containers import module as containers
from modules.ikescan import module as ikescan
from modules.imap_pop3 import module as imap_pop3
from modules.mdns import module as mdns
from modules.netbios import module as netbios
from modules.oracle import module as oracle
from modules.rpcbind import module as rpcbind
from modules.snmp_sweep import module as snmp_sweep
from modules.tftp import module as tftp
from modules.vpn_appliance import module as vpn_appliance
from tests.test_app import client, make_engagement, wait_for  # noqa: F401
from tests.test_nmap_udp import with_caps  # noqa: F401


def parse(tmp_path, module, port, ports_xml, service_xml="", proto="tcp"):
    (tmp_path / f"{module.id}.xml").write_text(
        f'<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        f'<address addr="127.0.0.1" addrtype="ipv4"/><ports>'
        f'<port protocol="{proto}" portid="{port}"><state state="open"/>{service_xml}{ports_xml}</port>'
        f'</ports></host><runstats><finished/></runstats></nmaprun>')
    return module.parse(tmp_path, f"127.0.0.1:{port}")


def titles(result):
    return [(f.severity, f.title) for f in result.findings]


def script(sid, output):
    return f'<script id="{sid}" output="{output}"/>'


# --- Oracle -----------------------------------------------------------------------

def test_oracle_command_safe_vs_sids():
    safe = oracle.build_command("10.0.0.5:1521", oracle.resolve_options({}), Context())
    scripts = safe[safe.index("--script") + 1]
    assert "+oracle-tns-version" in scripts and "oracle-sid-brute" not in scripts and "-sV" in safe
    sids = oracle.build_command("10.0.0.5:1521", oracle.resolve_options({"checks": "sids"}), Context())
    assert "+oracle-sid-brute" in sids[sids.index("--script") + 1]


def test_oracle_reports_exposed_listener_with_version(tmp_path):
    r = parse(tmp_path, oracle, 1521,
              script("oracle-tns-version", "Version: 11.2.0.2.0&#10;Thread: 2"),
              service_xml='<service name="oracle-tns" product="Oracle TNS Listener"/>')
    assert any(sev == "unrated" and "TNS listener exposed" in t for sev, t in titles(r))
    assert "11.2.0.2.0" in r.summary


def test_oracle_sids_found(tmp_path):
    r = parse(tmp_path, oracle, 1521,
              script("oracle-tns-version", "Version: 19.0") + script("oracle-sid-brute", "ORCL&#10;XE&#10;PROD"))
    assert any("SIDs found: 3" in t for _, t in titles(r)) and "3 SID(s)" in r.summary


# --- Cassandra --------------------------------------------------------------------

def test_cassandra_unauth_access(tmp_path):
    r = parse(tmp_path, cassandra, 9160,
              script("cassandra-info", "Cluster name: Test Cluster&#10;Version: 3.11.10"))
    assert any(sev == "high" and "unauthenticated access" in t for sev, t in titles(r))
    assert "v3.11.10" in r.summary and "Test Cluster" in r.summary


def test_cassandra_no_output_is_empty(tmp_path):
    r = parse(tmp_path, cassandra, 9160, "")
    assert r.status == "empty"


def test_service_target_required():
    for module in (oracle, cassandra, imap_pop3, containers, snmp_sweep, tftp, netbios, mdns, rpcbind,
                   vpn_appliance):
        with pytest.raises(ValueError):
            module.build_command("127.0.0.1", module.resolve_options({}), Context())


# --- IMAP / POP3 ------------------------------------------------------------------

def test_imap_pop3_picks_scripts_from_service():
    imap = imap_pop3.build_command("10.0.0.5:143", imap_pop3.resolve_options({}), Context(service_name="imap"))
    assert imap[imap.index("--script") + 1] == "+imap-capabilities,+imap-ntlm-info"
    pop = imap_pop3.build_command("10.0.0.5:110", imap_pop3.resolve_options({}), Context(service_name="pop3"))
    assert pop[pop.index("--script") + 1] == "+pop3-capabilities,+pop3-ntlm-info"


def test_imap_plaintext_login_without_starttls_is_unrated(tmp_path):
    r = parse(tmp_path, imap_pop3, 143, script("imap-capabilities", "IMAP4rev1 LOGIN SASL-IR"))
    assert any(sev == "unrated" and "plaintext login without STARTTLS" in t for sev, t in titles(r))


def test_imap_with_starttls_not_flagged(tmp_path):
    r = parse(tmp_path, imap_pop3, 143, script("imap-capabilities", "IMAP4rev1 STARTTLS LOGINDISABLED"))
    assert all("plaintext login" not in t for _, t in titles(r))
    assert any(t == "IMAP capabilities" for _, t in titles(r))


def test_imaps_993_not_flagged_plaintext(tmp_path):
    # Implicit TLS from the start: a plaintext-login capability is fine there.
    r = parse(tmp_path, imap_pop3, 993, script("imap-capabilities", "IMAP4rev1 LOGIN"))
    assert all("plaintext login" not in t for _, t in titles(r))


def test_pop3_ntlm_info_reported(tmp_path):
    r = parse(tmp_path, imap_pop3, 110,
              script("pop3-capabilities", "USER SASL") + script("pop3-ntlm-info", "Target_Name: CORP"))
    assert any(sev == "info" and "NTLM information disclosed" in t for sev, t in titles(r))


# --- Containers / orchestration ---------------------------------------------------

def test_docker_plaintext_api_is_high(tmp_path):
    r = parse(tmp_path, containers, 2375, script("http-title", "Site doesn't have a title (application/json)."),
              service_xml='<service name="docker"/>')
    sev, title = titles(r)[0]
    assert sev == "high" and "Docker Engine API (plaintext HTTP)" in title


def test_kubernetes_api_is_unrated(tmp_path):
    r = parse(tmp_path, containers, 6443, script("ssl-cert", "Subject: CN=kube-apiserver"))
    sev, title = titles(r)[0]
    assert sev == "unrated" and "Kubernetes API server" in title


def test_etcd_is_high(tmp_path):
    r = parse(tmp_path, containers, 2379, "")
    assert titles(r)[0][0] == "high" and "etcd" in titles(r)[0][1]


# --- SNMP community sweep / v3 ----------------------------------------------------

def test_snmp_sweep_finds_community_strings(tmp_path):
    r = parse(tmp_path, snmp_sweep, 161,
              script("snmp-brute", "public - Valid credentials&#10;private - Valid credentials"), proto="udp")
    assert any(sev == "unrated" and "community string(s) accepted" in t for sev, t in titles(r))
    assert "2 community string(s)" in r.summary


def test_snmp_sweep_v3_engine_info(tmp_path):
    r = parse(tmp_path, snmp_sweep, 161, script("snmp-info", "enterprise: net-snmp&#10;engineIDData: 80001f88"),
              proto="udp")
    assert any(sev == "info" and "SNMPv3 engine information" in t for sev, t in titles(r))


def test_snmp_sweep_silent_is_empty(tmp_path):
    (tmp_path / "snmp-sweep.xml").write_text(
        '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>'
        '<ports><port protocol="udp" portid="161"><state state="open|filtered" reason="no-response"/></port>'
        '</ports></host><runstats><finished/></runstats></nmaprun>')
    assert snmp_sweep.parse(tmp_path, "127.0.0.1:161").status == "empty"


# --- TFTP / NetBIOS / mDNS / rpcbind ----------------------------------------------

def test_tftp_exposed(tmp_path):
    r = parse(tmp_path, tftp, 69, script("tftp-enum", "/config.txt found"), proto="udp")
    assert any("TFTP service exposed" in t for _, t in titles(r)) and "TFTP exposed" in r.summary


def test_netbios_host_info(tmp_path):
    r = parse(tmp_path, netbios, 137, script("nbstat", "Name: WEB01&#10;Workgroup: CORP"), proto="udp")
    assert any("NetBIOS name service exposed" in t for _, t in titles(r))
    assert any("NetBIOS host information" in t for _, t in titles(r))


def test_mdns_services(tmp_path):
    r = parse(tmp_path, mdns, 5353, script("dns-service-discovery", "9/tcp workstation: WEB01"), proto="udp")
    assert any("mDNS responder exposed" in t for _, t in titles(r))


def test_rpcbind_programs(tmp_path):
    r = parse(tmp_path, rpcbind, 111,
              script("rpcinfo", "100000  2,3,4  111/tcp  rpcbind&#10;100003  3,4  2049/tcp  nfs"))
    assert any("portmapper exposed" in t for _, t in titles(r))
    assert any("RPC programs registered" in t for _, t in titles(r))


# --- VPN appliance ----------------------------------------------------------------

def test_sslvpn_vendor_fingerprint(tmp_path):
    r = parse(tmp_path, vpn_appliance, 10443, script("ssl-cert", "Subject: CN=sslvpn, O=Fortinet Ltd"))
    sev, title = titles(r)[0]
    assert sev == "unrated" and "Fortinet" in title


def test_openvpn_detected(tmp_path):
    r = parse(tmp_path, vpn_appliance, 1194, "", service_xml='<service name="openvpn"/>')
    assert titles(r)[0][1] == "OpenVPN endpoint detected"


def test_pptp_detected_unrated(tmp_path):
    r = parse(tmp_path, vpn_appliance, 1723, "", service_xml='<service name="pptp"/>')
    assert titles(r)[0][0] == "unrated" and "PPTP" in titles(r)[0][1]


def test_unknown_vpn_port_is_info(tmp_path):
    r = parse(tmp_path, vpn_appliance, 10443, script("http-title", "Login"))
    assert titles(r)[0][0] == "info" and "Possible VPN appliance" in titles(r)[0][1]


# --- ike-scan IKEv2 ---------------------------------------------------------------

def test_ikescan_ikev2_option():
    cmd = ikescan.build_command("10.0.0.5:500", ikescan.resolve_options({"checks": "ikev2"}), Context())
    assert "--ikev2" in cmd and "-A" not in cmd
    v1 = ikescan.build_command("10.0.0.5:500", ikescan.resolve_options({"checks": "aggressive"}), Context())
    assert "--ikev2" not in v1 and "-A" in v1


# --- offering: the modules appear on an infra engagement once Nmap finds their services -----------

@pytest.fixture
def tcp_scanned(client, monkeypatch):  # noqa: F811
    monkeypatch.setenv("FAKE_NMAP_FIXTURE", "nmap_coverage.xml")
    eid = make_engagement(client, name="Coverage TCP", scope="127.0.0.1", kind="infra")
    res = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "127.0.0.1"})
    wait_for(client, res.json()["job_id"])
    return eid


def _target(client, eid, tool):  # noqa: F811
    return client.get(f"/engagements/{eid}/modules/{tool}/preview").json().get("target")


def test_tcp_coverage_modules_are_offered(client, tcp_scanned):  # noqa: F811
    eid = tcp_scanned
    assert _target(client, eid, "oracle") == "127.0.0.1:1521"
    assert _target(client, eid, "cassandra") == "127.0.0.1:9160"
    assert _target(client, eid, "imap-pop3") == "127.0.0.1:143"
    assert _target(client, eid, "containers") == "127.0.0.1:2375"       # offered by name "docker"
    assert _target(client, eid, "rpcbind") == "127.0.0.1:111"
    assert _target(client, eid, "vpn-appliance") == "127.0.0.1:10443"   # named from the table: accepts_guessed
    page = client.get(f"/engagements/{eid}").text
    assert 'id="section-containers"' in page   # the new infra family section renders


@pytest.fixture
def udp_scanned(client, with_caps, monkeypatch):  # noqa: F811
    monkeypatch.delenv("FAKE_NMAP_FIXTURE", raising=False)
    monkeypatch.setenv("FAKE_NMAP_UDP_FIXTURE", "nmap_coverage_udp.xml")
    eid = make_engagement(client, name="Coverage UDP", scope="127.0.0.1", kind="infra")
    res = client.post(f"/engagements/{eid}/modules/nmap-udp/run", data={"target": "127.0.0.1"})
    wait_for(client, res.json()["job_id"])
    return eid


def test_udp_coverage_modules_are_offered(client, udp_scanned):  # noqa: F811
    eid = udp_scanned
    assert _target(client, eid, "snmp-sweep") == "127.0.0.1:161"
    assert _target(client, eid, "tftp") == "127.0.0.1:69"
    assert _target(client, eid, "netbios") == "127.0.0.1:137"
    assert _target(client, eid, "mdns") == "127.0.0.1:5353"
