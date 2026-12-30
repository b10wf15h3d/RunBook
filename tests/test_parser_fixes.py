"""Parser and module fixes, using output in the form the real tools print it: the database scripts, errors from
enum4linux-ng and Katana, weak TLS on PostgreSQL, TFTP file names, Nmap script names and the FTP backdoor checks."""
import itertools
import json
from pathlib import Path

import pytest

from app.db import session_scope
from app.models import Activity, Job
from app.registry import all_modules
from modules.base import Context
from modules.couchdb import module as couchdb
from modules.elasticsearch import module as elasticsearch
from modules.ftp import module as ftp
from modules.katana import module as katana
from modules.mongodb import module as mongodb
from modules.postgresql import module as postgresql
from modules.smb import module as smb
from modules.subfinder import module as subfinder
from modules.tftp import module as tftp
from sqlmodel import col, select
from tests.test_app import client, make_engagement, wait_for  # noqa: F401

NMAP_SCRIPTS = Path("/usr/share/nmap/scripts")


def scripted(tmp_path, module, port, script_id, output, extra="", proto="tcp"):
    """Parse an Nmap result in which one script printed `output` (indented as Nmap writes it)."""
    text = "&#10;  " + "&#10;  ".join(output.replace("&", "&amp;").replace('"', "&quot;").split("\n"))
    (tmp_path / f"{module.id}.xml").write_text(
        f'<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports>'
        f'<port protocol="{proto}" portid="{port}"><state state="open"/>{extra}'
        f'<script id="{script_id}" output="{text}"/></port></ports></host><runstats><finished/></runstats></nmaprun>')
    return module.parse(tmp_path, f"127.0.0.1:{port}")


def severities(result):
    return {f.title: f.severity for f in result.findings}


# --- MongoDB and CouchDB ---------------------------------------------------------------

def test_open_mongodb_with_a_database_called_auth_is_not_read_as_protected(tmp_path):
    out = "ok = 1\ndatabases\n  0\n    name = auth\n    sizeOnDisk = 40960\ntotalSize = 40960"
    r = scripted(tmp_path, mongodb, 27017, "mongodb-databases", out)
    assert severities(r)["MongoDB: unauthenticated database access"] == "high"
    assert "auth required" not in r.summary


def test_mongodb_that_refuses_is_protected(tmp_path):
    out = "code = 13\nok = 0\nerrmsg = command listDatabases requires authentication\ncodeName = Unauthorized"
    r = scripted(tmp_path, mongodb, 27017, "mongodb-databases", out)
    assert r.status == "ok" and "auth required" in r.summary


@pytest.mark.parametrize("names", ["1 = _users\n2 = authentication\n3 = customers", "1 = forbidden_items"])
def test_open_couchdb_is_high_whatever_its_databases_are_called(tmp_path, names):
    r = scripted(tmp_path, couchdb, 5984, "couchdb-databases", names)
    assert severities(r)["CouchDB: unauthenticated database access"] == "high"
    assert "auth required" not in r.summary


@pytest.mark.parametrize("module, port, script, out", [
    (mongodb, 27017, "mongodb-databases", "ERROR: Script execution failed (use -d to debug)"),
    (couchdb, 5984, "couchdb-databases", "127.0.0.1 did not respond with any data."),
])
def test_an_unclear_database_answer_is_not_a_clean_result(tmp_path, module, port, script, out):
    r = scripted(tmp_path, module, port, script, out)
    assert r.status == "partial" and "Couldn't tell" in r.summary
    assert "high" not in severities(r).values()


# --- enum4linux-ng errors ----------------------------------------------------------------

def smb_result(tmp_path, errors):
    data = {"target": {"host": "127.0.0.1"}, "smb_dialects": {"SMB1 only": False, "SMB 1.0": False},
            "sessions": {"sessions_possible": True, "null": True}, "errors": errors}
    (tmp_path / "enum4linux-ng.json").write_text(json.dumps(data))
    return smb.parse(tmp_path, "127.0.0.1:445")


def test_smb_errors_are_not_hidden_by_findings(tmp_path):
    r = smb_result(tmp_path, {"shares": {"enum_shares": ["Could not list shares: STATUS_ACCESS_DENIED"]},
                              "users": {"enum_users": ["Could not find users via querydispinfo"]}})
    assert r.status == "partial" and "shares, users" in r.summary
    assert "enum4linux-ng errors" in severities(r)
    assert any("null session" in t.lower() for t in severities(r))


def test_smb_refused_ldap_alone_is_not_a_failed_check(tmp_path):
    r = smb_result(tmp_path, {"listeners": {"enum_listeners": [
        "Could not connect to LDAP on 389/tcp: connection refused",
        "Could not connect to LDAPS on 636/tcp: connection refused"]}})
    assert r.status == "ok"


# --- Katana ----------------------------------------------------------------------------

def katana_result(tmp_path, *records):
    (tmp_path / "katana.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))
    return katana.parse(tmp_path, "http://127.0.0.1")


FAILED = {"request": {"method": "GET", "endpoint": "http://127.0.0.1"},
          "error": 'Get "http://127.0.0.1": dial tcp 127.0.0.1:80: connect: connection refused'}


def test_katana_failed_requests_are_not_endpoints(tmp_path):
    r = katana_result(tmp_path, FAILED)
    assert r.status == "empty" and "connection refused" in r.summary and not r.findings


def test_katana_counts_only_what_answered(tmp_path):
    answered = {"request": {"method": "GET", "endpoint": "http://127.0.0.1/a"}, "response": {"status_code": 200}}
    r = katana_result(tmp_path, answered, FAILED)
    assert r.findings[0].title == "1 endpoint(s) discovered" and "1 request(s) failed" in r.summary


# --- PostgreSQL TLS -----------------------------------------------------------------------

@pytest.mark.parametrize("out, expected", [
    ("TLSv1.1:\n  ciphers:\n    TLS_RSA_WITH_AES_128_CBC_SHA - A\nleast strength: A",
     {"PostgreSQL: weak TLS protocols (TLSv1.1)": "medium"}),
    ("TLSv1.2:\n  ciphers:\n    TLS_RSA_WITH_RC4_40_MD5 - E\nleast strength: E",
     {"PostgreSQL TLS cipher strength: E": "high"}),
    ("TLSv1.0:\n  ciphers:\n    TLS_DH_anon_WITH_RC4_128_MD5 - F\nleast strength: F",
     {"PostgreSQL: weak TLS protocols (TLSv1.0)": "medium", "PostgreSQL TLS cipher strength: F": "high"}),
    ("TLSv1.2:\n  ciphers:\n    TLS_AES_128_GCM_SHA256 - A\nleast strength: A",
     {"PostgreSQL TLS ciphers: grade A": "info"}),
])
def test_postgresql_weak_tls(tmp_path, out, expected):
    r = scripted(tmp_path, postgresql, 5432, "ssl-enum-ciphers", out)
    assert severities(r) == expected


# --- TFTP ---------------------------------------------------------------------------------

def test_tftp_files_are_counted_and_configs_pointed_out(tmp_path):
    r = scripted(tmp_path, tftp, 69, "tftp-enum", "bootrom.ld\nrunning-config\nsip.cfg", proto="udp")
    listed = next(f for f in r.findings if f.title == "TFTP files readable: 3")
    assert listed.severity == "unrated" and "running-config, sip.cfg" in listed.detail
    assert "bootrom.ld," not in listed.detail.split("key files")[1]
    assert "3 file(s)" in r.summary


# --- Subfinder's option -------------------------------------------------------------------

def test_subfinder_recursive_is_described_as_upstream_has_it():
    option = next(o for o in subfinder.options() if o.name == "recursive")
    words = f"{option.label} {option.help} " + " ".join(c.label for c in option.choices)
    assert "fewer" in words and "enumerate found subdomains" not in words


# --- every Nmap script a module names exists ----------------------------------------------

def scripts_named():
    for module in all_modules():
        if module.binary != "nmap":
            continue
        options = [[(o.name, c.value) for c in o.choices] for o in module.options() if o.choices]
        target = "192.0.2.1:9999" if module.target_type == "service" else "192.0.2.1"
        for combo in itertools.product(*options):
            command = module.build_command(target, dict(combo), Context())
            if "--script" in command:
                for name in command[command.index("--script") + 1].split(","):
                    yield module.id, name.lstrip("+")


def test_runbooks_own_script_is_there():
    own = {name for _, name in scripts_named() if name.endswith(".nse")}
    assert own and all(Path(name).is_file() for name in own)


@pytest.mark.skipif(not NMAP_SCRIPTS.is_dir(), reason="Nmap's scripts aren't installed")
def test_every_nmap_script_name_exists():
    missing = {(module, name) for module, name in scripts_named()
               if not name.endswith(".nse") and not (NMAP_SCRIPTS / f"{name}.nse").is_file()}
    assert not missing


# --- Elasticsearch -------------------------------------------------------------------------

def test_elasticsearch_asking_for_a_password_is_protected(tmp_path):
    r = scripted(tmp_path, elasticsearch, 9200, "runbook-http-root",
                 'status: 401\n{"error":{"type":"security_exception"},"status":401}')
    assert r.status == "ok" and "auth required (HTTP 401)" in r.summary
    assert "high" not in severities(r).values()


def test_elasticsearch_with_no_answer_is_not_a_clean_result(tmp_path):
    r = scripted(tmp_path, elasticsearch, 9200, "runbook-http-root", "no HTTP response")
    assert r.status == "partial"


# --- FTP backdoor checks -------------------------------------------------------------------

def ftp_scripts(**options):
    command = ftp.build_command("192.0.2.5:21", ftp.resolve_options(options), Context())
    return command[command.index("--script") + 1]


def test_no_exploit_script_runs_unless_asked_for():
    for checks in ("all", "safe", "anon"):
        assert "backdoor" not in ftp_scripts(checks=checks)
    assert "+ftp-vsftpd-backdoor,+ftp-proftpd-backdoor" in ftp_scripts(checks="safe", exploit="on")


def test_exploit_checks_need_a_yes_and_are_logged(client):
    eid = make_engagement(client, name="FTP", scope="192.0.2.5", kind="infra")
    client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "192.0.2.5"})
    with session_scope() as session:
        job = session.exec(select(Job).where(Job.engagement_id == eid)).first()
    wait_for(client, job.id)
    from app.models import Service
    with session_scope() as session:
        session.add(Service(engagement_id=eid, job_id=job.id, host="192.0.2.5", port=21, name="ftp", method="probed", in_scope=True))
        session.commit()
    url = f"/engagements/{eid}/modules/ftp"
    data = {"target": "192.0.2.5:21", "opt_exploit": "on"}
    shown = client.get(f"{url}/preview", params=data).json()
    assert "exploit" in shown.get("confirm", "") and "vsftpd-backdoor" in shown.get("command", ""), shown
    for path, extra in (("run", {}), ("run-all", {"subset": ""})):
        refused = client.post(f"{url}/{path}", data={**data, **extra})
        assert refused.status_code == 400 and "confirm" in refused.json()["error"]
    queued = client.post(f"{url}/run", data={**data, "confirmed": "yes"}).json()
    wait_for(client, queued["job_id"])
    with session_scope() as session:
        entries = session.exec(select(Activity).where(Activity.engagement_id == eid,
                                                      col(Activity.action) == "exploitation confirmed")).all()
    assert len(entries) == 1 and f"Job #{queued['job_id']}" in entries[0].detail
    assert client.get(f"{url}/preview", params={"target": "192.0.2.5:21"}).json()["confirm"] == ""
