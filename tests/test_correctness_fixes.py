"""Correctness fixes checked against real tool output (captured in tests/fixtures).

The NetExec, rsync, ftp-proftpd, enum4linux-ng, Nmap-rdp, PostgreSQL and MongoDB samples here were
captured from the real tools (NetExec built from current source; Nmap 7.94; rsync 3.2.8; the
ProFTPD and MongoDB Nmap script outputs built from the scripts' own documented output). The
command-building and live-output tests need no external tool.
"""
import shutil
from pathlib import Path

from app.jobs import MAX_MEMORY_LINES, JobRunner
from modules.base import Context
from modules.ffuf import module as ffuf
from modules.ftp import module as ftp
from modules.nikto import module as nikto
from modules.mongodb import module as mongodb
from modules.netexec import module as nxc_smb
from modules.netexec_nfs import module as nxc_nfs
from modules.netexec_rdp import module as nxc_rdp
from modules.netexec_winrm import module as nxc_winrm
from modules.nmap import ipv6_args
from modules.postgresql import module as postgresql
from modules.rdp import module as rdp
from modules.rsync import module as rsync
from modules.smb import module as smb

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def parse_with(module, fixture, saved_as, target, command="x"):
    import tempfile
    folder = Path(tempfile.mkdtemp())
    # Some modules (NetExec SMB) recover which check ran from the saved command line.
    (folder / "command.txt").write_text(command + "\n")
    shutil.copy(FIXTURES / fixture, folder / saved_as)
    return module.parse(folder, target)


def titles(result):
    return [f.title for f in result.findings]


def sevs(result):
    return {f.title: f.severity for f in result.findings}


# --- NetExec SMB -------------------------------------------------------------------

def test_netexec_smb_enum_real_output():
    r = parse_with(nxc_smb, "nxc_smb_enum.out", nxc_smb.stdout_file, "127.0.0.1:445")
    t = titles(r)
    assert any("Null session" in x for x in t)
    assert any(x == "Accessible share: data" for x in t)
    assert any("Weak minimum password length" in x for x in t)
    assert any("No account lockout threshold" in x for x in t)
    # The domain name on the "Enumerated N local users" line must not become a bogus user finding.
    assert not any("domain user" in x and " 1 " not in x and x.endswith("CORP") for x in t)


def test_netexec_coerce_vulnerable_is_reported():
    """The dangerous one: nxc prints "VULNERABLE, PetitPotam" (verb first). The old regex missed it
    and reported exploitable hosts as not vulnerable."""
    r = parse_with(nxc_smb, "nxc_smb_coerce.out", nxc_smb.stdout_file, "127.0.0.1:445",
                   command="nxc smb 127.0.0.1 -u '' -p '' -M coerce_plus --timeout 10")
    exploitable = [x for x in titles(r) if x.startswith("Coerce:") and "exploitable" in x]
    assert exploitable, titles(r)
    assert all(sevs(r)[x] == "high" for x in exploitable)
    assert not any("not vulnerable" in x.lower() for x in titles(r))


def test_netexec_zerologon_not_a_dc_is_not_a_clean_pass():
    r = parse_with(nxc_smb, "nxc_smb_zerologon.out", nxc_smb.stdout_file, "127.0.0.1:445",
                   command="nxc smb 127.0.0.1 -u '' -p '' -M zerologon --timeout 10")
    assert any("could not be tested" in x for x in titles(r))


def test_netexec_winrm_https_command_is_valid():
    """nxc winrm has no --ssl flag and -p is the password: 5986 must use --port and --check-proto."""
    cmd = nxc_winrm.build_command("10.0.0.5:5986", {"timeout": "10"}, Context())
    assert "--ssl" not in cmd
    assert cmd[cmd.index("--port") + 1] == "5986"
    assert cmd[cmd.index("--check-proto") + 1] == "https"
    assert nxc_winrm.build_command("10.0.0.5:5985", {"timeout": "10"}, Context())[
        nxc_winrm.build_command("10.0.0.5:5985", {"timeout": "10"}, Context()).index("--check-proto") + 1] == "http"


def test_netexec_rdp_command_uses_port_flag_and_handles_empty_output():
    cmd = nxc_rdp.build_command("10.0.0.5:3390", {"timeout": "10"}, Context())
    assert "--port" in cmd and "3390" in cmd and "-p" not in cmd
    # Empty output used to raise ParseError (job failed); now it's an empty result.
    import tempfile
    folder = Path(tempfile.mkdtemp())
    (folder / "command.txt").write_text("x\n")
    (folder / nxc_rdp.stdout_file).write_text("")
    assert nxc_rdp.parse(folder, "10.0.0.5:3390").status == "empty"


def test_netexec_rdp_no_nla_flagged_from_real_output():
    r = parse_with(nxc_rdp, "nxc_rdp_nonla.out", nxc_rdp.stdout_file, "127.0.0.1:3390")
    assert any("no screenshot" in x.lower() or "NLA not required" in x for x in titles(r))


def test_netexec_nfs_share_path_parsed_correctly():
    """The old parser grabbed a slash inside the storage figure (14.1GB/252.0GB) and reported the
    share as /252.0GB."""
    r = parse_with(nxc_nfs, "nxc_nfs_shares.out", nxc_nfs.stdout_file, "127.0.0.1:2049")
    t = titles(r)
    assert any("exported to everyone: /data" in x for x in t), t
    assert not any("/252.0GB" in x or "/19.5GB" in x for x in t)


# --- IPv6 --------------------------------------------------------------------------

def test_ipv6_flag_only_for_ipv6():
    assert ipv6_args("2001:db8::10") == ["-6"]
    assert ipv6_args("10.0.0.5") == []
    assert ipv6_args("example.com") == []


def test_service_module_adds_dash6_for_ipv6_target():
    cmd = ftp.build_command("[2001:db8::10]:21", {"checks": "safe", "timing": "T2"}, Context())
    assert "-6" in cmd
    assert "-6" not in ftp.build_command("10.0.0.5:21", {"checks": "safe", "timing": "T2"}, Context())


# --- rsync -------------------------------------------------------------------------

def test_rsync_lists_modules_including_one_without_a_comment():
    r = parse_with(rsync, "rsync_modules.out", rsync.stdout_file, "127.0.0.1:873")
    assert r.status == "ok"
    assert "2 modules" in r.summary
    detail = r.findings[0].detail
    assert "backups" in detail and "www" in detail


def test_rsync_refused_is_not_a_clean_result():
    r = parse_with(rsync, "rsync_refused.out", rsync.stdout_file, "127.0.0.1:873")
    assert r.status == "empty"
    assert not r.findings


# --- ftp ProFTPD backdoor (21) -----------------------------------------------------

def test_ftp_proftpd_backdoor_is_recorded():
    r = parse_with(ftp, "ftp_proftpd.xml", "ftp.xml", "203.0.113.5:21")
    hit = [f for f in r.findings if "ProFTPD" in f.title and "backdoor" in f.title.lower()]
    assert hit, titles(r)
    assert hit[0].severity == "critical"
    assert "CVE-2010-20103" in hit[0].title


# --- enum4linux-ng sessions (22) ---------------------------------------------------

def test_enum4linux_ng_reports_null_and_guest_sessions():
    r = parse_with(smb, "enum4linux_ng_sessions.json", "enum4linux-ng.json", "127.0.0.1:445")
    t = titles(r)
    assert any("null session" in x.lower() for x in t), t
    assert any("guest session" in x.lower() for x in t), t
    assert any("lockout" in x.lower() for x in t), t


# --- Nmap RDP NLA (23) -------------------------------------------------------------

def test_nmap_rdp_connections_without_nla_flagged():
    r = parse_with(rdp, "rdp_no_nla.xml", "rdp.xml", "127.0.0.1:3390")
    assert any("without NLA" in x for x in titles(r)), titles(r)
    assert not any(x == "RDP: NLA required" for x in titles(r))


# --- PostgreSQL / MongoDB (24) -----------------------------------------------------

def test_postgresql_only_flags_self_signed_not_every_cert():
    r = parse_with(postgresql, "postgresql_selfsigned.xml", "postgresql.xml", "127.0.0.1:5432")
    cert = [f for f in r.findings if "TLS certificate" in f.title]
    assert cert and "self-signed" in cert[0].title
    assert cert[0].severity == "unrated"


def test_mongodb_counts_databases_correctly():
    r = parse_with(mongodb, "mongodb_noauth.xml", "mongodb.xml", "203.0.113.5:27017")
    hit = [f for f in r.findings if "unauthenticated database access" in f.title]
    assert hit and hit[0].severity == "high"
    assert "4 database(s)" in hit[0].detail


# --- Live output past the in-memory buffer limit (2d) ------------------------------

def test_live_output_survives_buffer_trim():
    """Once the buffer is trimmed, the stream's growing absolute index must still map onto the
    kept lines — without the dropped-line offset the live view froze on noisy tools."""
    runner = JobRunner()
    jid = 999
    with runner._lock:
        runner._output[jid] = []
        runner._dropped[jid] = 0
    total = MAX_MEMORY_LINES + 500
    for i in range(total):
        runner._emit(jid, f"line{i}")
    # A stream that has already consumed total-10 lines gets exactly the final 10, not nothing.
    assert runner.lines(jid, total - 10) == [f"line{i}" for i in range(total - 10, total)]
    # A fresh reconnect (start 0) gets the current tail, oldest kept line first.
    tail = runner.lines(jid, 0)
    assert tail[0] == f"line{total - MAX_MEMORY_LINES}"
    assert tail[-1] == f"line{total - 1}"


# --- Partial scans reported, not shown as clean (2c) -------------------------------

def test_ffuf_partial_reason_detects_time_limit(tmp_path):
    (tmp_path / "stdout.log").write_text(
        ":: Progress: [101/300] ::\n[WARN] Maximum running time for entire process reached, exiting.\n")
    assert ffuf.partial_reason(tmp_path)


def test_nikto_partial_reason_detects_time_limit(tmp_path):
    (tmp_path / "stdout.log").write_text(
        "+ ERROR: Host maximum execution time of 3600 seconds reached\n")
    assert nikto.partial_reason(tmp_path)


def test_partial_reason_empty_when_tool_finished(tmp_path):
    (tmp_path / "stdout.log").write_text(":: Progress: [300/300] :: done\n")
    assert ffuf.partial_reason(tmp_path) == ""
    assert nikto.partial_reason(tmp_path) == ""


# --- Option 26: don't scan a Windows host twice (139 + 445) ------------------------

def test_smb_modules_offer_one_target_per_host():
    """An SMB host with both 139/netbios-ssn and 445/microsoft-ds open should be offered once
    (preferring 445) — the enum4linux-ng and NetExec SMB commands take the host, not the port, so
    offering both just ran the identical scan twice."""
    from fastapi.testclient import TestClient
    from app.core import target_choices
    from app.db import session_scope
    from app.main import app
    from app.models import Engagement, Service
    from app.registry import get_module
    from test_app import make_engagement

    with TestClient(app) as client:          # app startup creates the tables
        eid = make_engagement(client, scope="10.0.0.5", kind="infra", name="dup smb")
        with session_scope() as s:
            for port, name in ((139, "netbios-ssn"), (445, "microsoft-ds")):
                s.add(Service(engagement_id=eid, job_id=1, host="10.0.0.5", port=port, protocol="tcp",
                              name=name, method="probed", in_scope=True))
            s.commit()
        with session_scope() as s:
            e = s.get(Engagement, eid)
            for module_id in ("netexec", "smb"):
                targets = target_choices(s, e, get_module(module_id))
                assert targets == ["10.0.0.5:445"], (module_id, targets)


# --- Option 27: results folder validated on save ----------------------------------

def test_results_dir_must_be_absolute_and_outside_the_checkout():
    from app.config import BASE_DIR, settings
    from app.main import _validate_results_dir

    def errs(value):
        out: list[str] = []
        _validate_results_dir(value, out)
        return out

    assert errs("")  == []                                      # blank = default folder
    assert errs("/tmp/rb-evidence") == []                       # absolute, outside the checkout
    assert errs(str(settings.results_dir / "acme")) == []       # under the configured results dir
    assert errs("client-evidence")                              # relative -> rejected
    assert errs("./out")                                        # relative -> rejected
    assert errs(str(BASE_DIR / "sneaky"))                       # absolute but inside the checkout -> rejected


# --- Option 28: natural host ordering ----------------------------------------------

def test_host_sort_key_orders_ips_numerically():
    from app.views import host_sort_key
    hosts = ["10.0.0.10", "10.0.0.2", "example.com", "10.0.0.1", "2001:db8::5", "acme.test"]
    assert sorted(hosts, key=host_sort_key) == [
        "10.0.0.1", "10.0.0.2", "10.0.0.10", "2001:db8::5", "acme.test", "example.com"]


# --- Option 8: clean up an orphaned scan on restart --------------------------------

def test_process_matches_guards_against_pid_reuse():
    import os
    from app.jobs import _process_matches
    assert _process_matches(os.getpid(), ["python3"]) is False   # our process isn't a "python3"
    assert _process_matches(None, ["nmap"]) is False
    assert _process_matches(2 ** 30, ["nmap"]) is False          # no such pid


def test_orphaned_scan_is_stopped_on_restart():
    """A tool that outlived the previous RunBook process (its recorded pid still alive and matching)
    is stopped on the next boot, instead of being left hitting the client with no way to stop it."""
    import json
    import os
    import signal
    import subprocess
    import time
    from fastapi.testclient import TestClient
    from app.db import session_scope
    from app.jobs import JobRunner, _process_matches
    from app.main import app
    from app.models import Job
    from test_app import make_engagement

    with TestClient(app) as client:
        eid = make_engagement(client, scope="10.0.0.5", kind="infra", name="orphan")
        # A stand-in tool in its own process group, exactly as RunBook launches one.
        child = subprocess.Popen(["sleep", "30"], start_new_session=True)
        try:
            with session_scope() as s:
                job = Job(engagement_id=eid, module="nmap", target="10.0.0.5",
                          command=json.dumps(["sleep", "30"]), status="running", pid=child.pid)
                s.add(job); s.commit(); jid = job.id
            assert _process_matches(child.pid, ["sleep", "30"])

            JobRunner().start()          # simulate the next boot
            assert child.wait(timeout=5) in (-signal.SIGTERM, -signal.SIGKILL)   # orphan was stopped

            with session_scope() as s:
                job = s.get(Job, jid)
                assert job.status == "failed"
                assert "has been stopped" in job.error
                assert job.pid is None
        finally:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except OSError:
                pass


# --- Option 9: single Ctrl+C exit --------------------------------------------------

def test_graceful_shutdown_timeout_is_capped():
    import inspect
    import app.__main__ as entry
    src = inspect.getsource(entry.main)
    assert "timeout_graceful_shutdown" in src   # so one Ctrl+C exits even with an SSE stream open
