"""Commands, parsers and offering for the data-store (Memcached, CouchDB, Elasticsearch) and
option-9 (SIP, Printer) modules added in the December review batch.

The Nmap XML here is synthetic — built to the shape real Nmap emits — because these servers couldn't be
stood up in the test environment; each sample says what it represents.
"""
import pytest

from modules.base import Context
from modules.couchdb import module as couchdb
from modules.elasticsearch import module as elasticsearch
from modules.memcached import AUTH_SCRIPT_PATH, module as memcached
from modules.printer import module as printer
from modules.sip import module as sip
from tests.test_app import client, make_engagement, wait_for  # noqa: F401


@pytest.fixture
def scanned_stores(client, monkeypatch):  # noqa: F811
    """An infra engagement where Nmap (TCP) found Memcached, CouchDB, Elasticsearch, JetDirect and IPP
    on 127.0.0.1 (CouchDB and Elasticsearch labelled 'http', JetDirect named only from the port table)."""
    monkeypatch.setenv("FAKE_NMAP_FIXTURE", "nmap_datastores.xml")
    eid = make_engagement(client, name="Data stores", scope="127.0.0.1", kind="infra")
    res = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "127.0.0.1"})
    wait_for(client, res.json()["job_id"])
    return eid


def parse(tmp_path, module, port, ports_xml):
    (tmp_path / f"{module.id}.xml").write_text(
        f'<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        f'<address addr="127.0.0.1" addrtype="ipv4"/><ports>{ports_xml}</ports></host>'
        f'<runstats><finished/></runstats></nmaprun>')
    return module.parse(tmp_path, f"127.0.0.1:{port}")


def titles(result):
    return [(f.severity, f.title) for f in result.findings]


# --- commands ---------------------------------------------------------------------

def test_commands_are_scoped_to_the_service_port():
    assert memcached.build_command("127.0.0.1:11211", memcached.resolve_options({}), Context()) == [
        "nmap", "-sT", "-Pn", "-T2", "-p", "11211", "--script", f"+memcached-info,+{AUTH_SCRIPT_PATH}",
        "-oX", "memcached.xml", "-oN", "memcached.txt", "127.0.0.1"]
    # CouchDB "Full" runs both scripts; "Safe" drops the database listing.
    full = couchdb.build_command("10.0.0.5:5984", couchdb.resolve_options({"checks": "all"}), Context())
    assert "+couchdb-databases" in full[full.index("--script") + 1] and "+couchdb-stats" in full[full.index("--script") + 1]
    safe = couchdb.build_command("10.0.0.5:5984", couchdb.resolve_options({"checks": "safe"}), Context())
    assert "couchdb-databases" not in safe[safe.index("--script") + 1]
    # Elasticsearch adds -sV for a robust version.
    es = elasticsearch.build_command("10.0.0.5:9200", elasticsearch.resolve_options({}), Context())
    assert "-sV" in es and es[es.index("--script") + 1].endswith("tools/nse/runbook-http-root.nse")


def test_ipv6_targets_add_dash_6():
    cmd = memcached.build_command("[2001:db8::1]:11211", memcached.resolve_options({}), Context())
    assert "-6" in cmd and cmd[-1] == "2001:db8::1"


def test_sip_uses_a_udp_scan():
    cmd = sip.build_command("127.0.0.1:5060", sip.resolve_options({}), Context())
    assert cmd[:2] in (["nmap", "-sU"], ["sudo", "-n"]) and "+sip-methods" in cmd
    assert cmd[cmd.index("-p") + 1] == "5060"


def test_service_target_is_required():
    for module in (memcached, couchdb, elasticsearch, sip, printer):
        with pytest.raises(ValueError):
            module.build_command("127.0.0.1", module.resolve_options({}), Context())


# --- parsers ----------------------------------------------------------------------

def test_memcached_unauthenticated_access(tmp_path):
    r = parse(tmp_path, memcached, 11211,
              '<port protocol="tcp" portid="11211"><state state="open"/>'
              '<script id="memcached-info" output="Server version: 1.6.18&#10;Process ID: 12&#10;Curr items: 42"/></port>')
    assert ("high", "Memcached: unauthenticated access") in titles(r)
    assert any("v1.6.18" in f.title for f in r.findings) and "NO AUTH" in r.summary


def test_memcached_closed_port_is_empty(tmp_path):
    r = parse(tmp_path, memcached, 11211,
              '<port protocol="tcp" portid="11211"><state state="closed" reason="reset"/></port>')
    assert r.status == "empty"


def test_couchdb_lists_databases_without_auth(tmp_path):
    r = parse(tmp_path, couchdb, 5984,
              '<port protocol="tcp" portid="5984"><state state="open"/>'
              '<script id="couchdb-stats" output="version: 3.3.2"/>'
              '<script id="couchdb-databases" output="1 = _users&#10;  2 = _replicator&#10;  3 = customers"/></port>')
    sev_titles = titles(r)
    assert ("high", "CouchDB: unauthenticated database access") in sev_titles
    assert any("v3.3.2" in t for _, t in sev_titles) and "NO AUTH" in r.summary


def test_couchdb_auth_required_is_not_flagged_high(tmp_path):
    r = parse(tmp_path, couchdb, 5984,
              '<port protocol="tcp" portid="5984"><state state="open"/>'
              '<script id="couchdb-databases" output="error = unauthorized&#10;  reason = You are not a server admin."/></port>')
    assert all(sev != "high" for sev, _ in titles(r)) and "auth required" in r.summary


def test_elasticsearch_banner_is_unauth_high(tmp_path):
    body = ('status: 200&#10;{ &quot;name&quot; : &quot;node-1&quot;, '
            '&quot;cluster_name&quot; : &quot;prod&quot;, &quot;version&quot; : { &quot;number&quot; : &quot;8.11.1&quot; }, '
            '&quot;tagline&quot; : &quot;You Know, for Search&quot; }')
    r = parse(tmp_path, elasticsearch, 9200,
              f'<port protocol="tcp" portid="9200"><state state="open"/>'
              f'<service name="http" product="Elasticsearch REST API" version="8.11.1"/>'
              f'<script id="runbook-http-root" output="{body}"/></port>')
    assert any(sev == "high" and "unauthenticated access" in t for sev, t in titles(r))
    assert any("v8.11.1" in t for _, t in titles(r)) and "NO AUTH" in r.summary


def test_elasticsearch_product_only_is_medium(tmp_path):
    # -sV fingerprinted ES but the banner markers weren't captured.
    r = parse(tmp_path, elasticsearch, 9200,
              '<port protocol="tcp" portid="9200"><state state="open"/>'
              '<service name="http" product="Elasticsearch REST API" version="8.11.1"/>'
              '<script id="runbook-http-root" output="status: 200"/></port>')
    assert any(sev == "medium" for sev, _ in titles(r)) and "likely open" in r.summary


def test_elasticsearch_other_service_not_confirmed(tmp_path):
    r = parse(tmp_path, elasticsearch, 9200,
              '<port protocol="tcp" portid="9200"><state state="open"/>'
              '<service name="http" product="nginx"/><script id="runbook-http-root" output="status: 404"/></port>')
    assert titles(r) == [("info", "Elasticsearch not confirmed on this port")]


def test_sip_reports_exposure_and_methods(tmp_path):
    r = parse(tmp_path, sip, 5060,
              '<port protocol="udp" portid="5060"><state state="open"/>'
              '<script id="sip-methods" output="INVITE, ACK, CANCEL, OPTIONS, BYE, REGISTER"/></port>')
    sev_titles = titles(r)
    assert ("unrated", "SIP/VoIP service exposed") in sev_titles
    assert ("info", "SIP methods allowed") in sev_titles and "REGISTER" in r.summary


def test_sip_silent_udp_port_is_empty(tmp_path):
    r = parse(tmp_path, sip, 5060,
              '<port protocol="udp" portid="5060"><state state="open|filtered" reason="no-response"/></port>')
    assert r.status == "empty"


def test_printer_raw_9100_is_low_with_pjl_guidance(tmp_path):
    r = parse(tmp_path, printer, 9100,
              '<port protocol="tcp" portid="9100"><state state="open"/><service name="jetdirect"/></port>')
    sev, title = titles(r)[0]
    assert sev == "low" and "Raw print port" in title
    assert "PRET" in r.findings[0].detail


def test_printer_ipp_is_info(tmp_path):
    r = parse(tmp_path, printer, 631,
              '<port protocol="tcp" portid="631"><state state="open"/>'
              '<service name="ipp" product="CUPS" version="2.4"/></port>')
    sev, title = titles(r)[0]
    assert sev == "info" and "IPP" in title and "CUPS 2.4" in r.findings[0].detail


# --- offering: the service_ports path (Elasticsearch/CouchDB on an HTTP-labelled port) -------------

def test_http_labelled_stores_are_offered_by_port(client, scanned_stores):  # noqa: F811
    """Nmap calls 9200/5984 'http', so name matching can't fire; the modules are offered by port."""
    eid = scanned_stores

    def target(tool):
        return client.get(f"/engagements/{eid}/modules/{tool}/preview").json().get("target")

    assert target("elasticsearch") == "127.0.0.1:9200"
    assert target("couchdb") == "127.0.0.1:5984"
    assert target("memcached") == "127.0.0.1:11211"   # offered by name
    # The jetdirect port was only named from the table (method="table"); accepts_guessed offers it anyway.
    assert target("printer") in ("127.0.0.1:9100", "127.0.0.1:631")
