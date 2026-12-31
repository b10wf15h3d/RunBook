"""What RunBook says about a job has to be true: a blocked, dead or half-tested target is never shown as clean, a
false positive never hides something else, and session checks obey the scope. The sample output is from real tools."""
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sqlmodel import select

from app import auth, issues
from app.config import BASE_DIR, settings
from app.core import run_all_label
from app.db import session_scope
from app.export import KEEP_FREE
from app.jobs import JobRunner, _process_matches, process_started, runner
from app.merge import issue_key, merge_findings
from app.models import Activity, AuthProfile, Finding, Job, Service
from app.registry import get_module
from app.scope import ScopeError, expand_range, normalise
from app.toolcheck import flag_deprecated
from modules.base import Context
from conftest import FIXTURES
from tests.test_app import TODAY, client, make_engagement, wait_for  # noqa: F401
from tests.test_job_runner_fixes import idle, job_row, until  # noqa: F401


def parse(module, folder, files, target="192.0.2.10"):
    for name, content in files.items():
        (folder / name).write_text(content if isinstance(content, str) else (FIXTURES / content[0]).read_text())
    return get_module(module).parse(folder, target)


# --- F05, F12: what Nmap did and didn't reach -------------------------------------------------

NMAP = """<nmaprun scanner="nmap"><scaninfo type="connect" protocol="tcp" services="80,443"/>{hosts}
<runstats><finished exit="success"/><hosts up="{up}" down="0" total="{up}"/></runstats></nmaprun>"""


def nmap_host(address, states, name="", reason="user-set"):
    ports = "".join(f'<port protocol="tcp" portid="{port}"><state state="{state}"/><service name="http" method="probed"/>'
                    "</port>" for port, state in states.items())
    names = f'<hostname name="{name}" type="user"/>' if name else ""
    return (f'<host><status state="up" reason="{reason}"/><address addr="{address}" addrtype="ipv4"/>'
            f"<hostnames>{names}</hostnames><ports>{ports}</ports></host>")


def test_a_host_that_blocks_every_port_was_not_tested(tmp_path):
    result = parse("nmap", tmp_path, {"nmap.xml": ("nmap_blocked.xml",)}, "127.0.0.3")
    assert result.status == "empty" and "No answer from 127.0.0.3" in result.summary
    assert result.coverage is None and not result.services


def test_silent_addresses_in_a_network_are_named_and_not_concluded_on(tmp_path):
    text = NMAP.format(up=2, hosts=nmap_host("192.0.2.10", {80: "open", 443: "closed"})
                       + nmap_host("192.0.2.11", {80: "filtered", 443: "filtered"}))
    result = parse("nmap", tmp_path, {"nmap.xml": text}, "192.0.2.0/24")
    assert result.status == "ok"
    assert result.summary.startswith("1 host(s) up, 1 open port(s)") and "didn't answer on any port: 192.0.2.11" in result.summary
    assert result.coverage.unreachable == {"192.0.2.11"}


def test_a_host_that_answered_ping_but_filters_everything_is_a_result(tmp_path):
    text = NMAP.format(up=1, hosts=nmap_host("192.0.2.10", {80: "filtered"}, reason="echo-reply"))
    result = parse("nmap", tmp_path, {"nmap.xml": text})
    assert result.status == "ok" and result.coverage.unreachable == {"192.0.2.10"}


def test_services_on_a_host_that_stops_answering_are_kept_and_reported(client, idle, monkeypatch):
    eid = make_engagement(client, name="Blocked", scope="192.0.2.0/24", kind="infra")
    with session_scope() as session:
        job = Job(engagement_id=eid, module="nmap", target="192.0.2.0/24", status="finished")
        session.add(job)
        session.commit()
        session.add(Service(engagement_id=eid, job_id=job.id, host="192.0.2.11", port=80, name="http", method="probed"))
        session.commit()
    text = NMAP.format(up=2, hosts=nmap_host("192.0.2.10", {80: "open"}) + nmap_host("192.0.2.11", {80: "filtered"}))
    fixture = FIXTURES.parent.parent / "tests" / "fixtures" / "nmap_blocked_net.xml"
    fixture.write_text(text)
    monkeypatch.setenv("FAKE_NMAP_FIXTURE", fixture.name)
    try:
        jid = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "192.0.2.0/24"}).json()["job_id"]
        assert wait_for(client, jid) == "finished"
    finally:
        fixture.unlink()
    row = job_row(jid)
    assert row.parse_status == "partial" and "1 service(s) found before are on hosts that didn't answer" in row.summary
    with session_scope() as session:
        kept = session.exec(select(Service).where(Service.engagement_id == eid, Service.host == "192.0.2.11")).one()
        assert kept.gone_job is None


def test_other_addresses_of_a_name_are_not_passed_over(tmp_path):
    xml = NMAP.format(up=1, hosts=nmap_host("192.0.2.10", {80: "open"}, name="www.example.test"))
    listed = "Other addresses for www.example.test (not scanned): 192.0.2.11 2001:db8::1\n"
    result = parse("nmap", tmp_path, {"nmap.xml": xml, "nmap.txt": listed}, "www.example.test")
    assert result.status == "partial" and "Not scanned: 192.0.2.11." in result.summary and "2001:db8::1" in result.summary
    # Only IPv6 left out: said, but the IPv4 scan is complete
    result = parse("nmap", tmp_path, {"nmap.txt": listed.replace("192.0.2.11 ", "")}, "www.example.test")
    assert result.status == "ok" and "IPv6 address(es) weren't scanned: 2001:db8::1" in result.summary


def test_all_addresses_of_a_name_are_one_service_that_says_where(tmp_path):
    nmap = get_module("nmap")
    options = nmap.resolve_options({"addresses": "all"})
    assert "--resolve-all" in nmap.build_command("www.example.test", options, Context())
    assert "--resolve-all" not in nmap.build_command("192.0.2.0/24", options, Context())
    hosts = "".join(nmap_host(a, {80: "open"}, name="www.example.test") for a in ("192.0.2.10", "192.0.2.11"))
    result = parse("nmap", tmp_path, {"nmap.xml": NMAP.format(up=2, hosts=hosts)}, "www.example.test")
    assert [(s.host, s.port, s.addresses) for s in result.services] == [
        ("www.example.test", 80, ["192.0.2.10", "192.0.2.11"])]
    assert {f.target for f in result.findings} == {"www.example.test (192.0.2.10)", "www.example.test (192.0.2.11)"}


# --- F06, F07, F24: dead targets, error pages and broken lines ----------------------------------

def test_ffuf_with_no_answers_tested_nothing(tmp_path):
    files = {"ffuf.json": ("ffuf_empty.json",), "stdout.log": ("ffuf_dead.stdout.log",)}
    result = parse("ffuf", tmp_path, files)
    assert result.status == "empty" and "none of the 4 requests got an answer" in result.summary
    assert get_module("ffuf").partial_reason(tmp_path) == ""       # it's worse than partial


def test_ffuf_with_some_errors_is_partial(tmp_path):
    line = ":: Progress: [{}/2000] :: Job [{}/2] :: 10 req/sec :: Duration: [0:01:00] :: Errors: {} ::\n"
    (tmp_path / "stdout.log").write_text(line.format(900, 1, 3) + line.format(2000, 1, 12) + line.format(50, 2, 0)
                                         + line.format(2000, 2, 200))
    ffuf = get_module("ffuf")
    assert ffuf.request_errors(tmp_path) == (4000, 212)       # both jobs of a recursive scan
    assert ffuf.partial_reason(tmp_path) == "212 of 4,000 requests got no answer"


def test_nikto_that_could_not_connect_tested_nothing(tmp_path):
    result = parse("nikto", tmp_path, {"nikto.json": ("nikto_dead.json",)})
    assert result.status == "empty" and "Unable to connect" in result.summary and not result.findings


@pytest.mark.parametrize("module, name", [("nuclei", "nuclei.jsonl"), ("katana", "katana.jsonl"), ("httpx", "httpx.jsonl")])
def test_a_line_that_cannot_be_read_makes_it_partial(tmp_path, module, name):
    good = (FIXTURES / name).read_text()
    assert parse(module, tmp_path, {name: good}).status == "ok"
    assert parse(module, tmp_path, {name: good + "{broken\n"}).status == "partial"


class Answers(BaseHTTPRequestHandler):
    """Answers each request with the server's answer(number, method, path) -> status."""
    def _reply(self):
        self.server.count += 1
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        status = self.server.answer(self.server.count, self.command, self.path)
        self.send_response(status)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_OPTIONS = do_TRACE = _reply

    def log_message(self, *args):
        pass


@pytest.fixture
def answering():
    """start(answer) -> (url, server)"""
    servers = []

    def start(answer=lambda number, method, path: 200):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Answers)
        server.answer, server.count, server.seen = answer, 0, []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}", server
    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def webcheck(folder, url, *args):
    subprocess.run([sys.executable, str(BASE_DIR / "tools" / "runbook_webcheck.py"), "--url", url, "--rate", "100", *args],
                   cwd=folder, check=True, capture_output=True, timeout=60)
    return get_module("webcheck").parse(folder, url)


@pytest.mark.parametrize("status", [401, 403, 429, 503])
def test_web_checks_never_call_an_error_page_clean(tmp_path, answering, status):
    url, server = answering(lambda *_: status)
    result = webcheck(tmp_path, url)
    assert result.status == "empty" and f"answered {status}" in result.summary
    assert server.count == 1      # and it doesn't keep asking


def test_web_checks_that_get_throttled_are_partial(tmp_path, answering):
    url, _ = answering(lambda number, *_: 200 if number <= 5 else 429)
    result = webcheck(tmp_path, url)
    assert result.status == "partial" and "inconclusive" in result.summary
    assert "HTTP methods" not in json.dumps(json.loads((tmp_path / "webcheck.json").read_text())["passed"])


def test_refusing_a_method_or_an_origin_is_still_a_good_answer(tmp_path, answering):
    url, _ = answering(lambda number, method, path: 501 if method == "TRACE" else 200)
    result = webcheck(tmp_path, url)
    assert result.status == "ok" and "the target answered 200" in result.summary


# --- F09, F21: merging -----------------------------------------------------------------------

def finding(module, title, target="https://a.test", detail="", **extra):
    return Finding(engagement_id=1, job_id=extra.pop("job_id", 1), module=module, target=target, title=title, detail=detail,
                   **extra)


def test_false_positive_does_not_hide_a_different_weakness(client):
    eid = make_engagement(client, name="Hidden", scope="a.test")
    nikto = "/: Cookie JSESSIONID created without the httponly flag"

    def add(session, *items):
        for item in items:
            item.engagement_id = eid
        session.add_all(items)
        session.commit()
        return issues.attach(session, eid, list(items))

    with session_scope() as session:
        first = finding("nikto", nikto, "a.test:443")
        add(session, first)
        first.triage = "false_positive"
        session.add(first)
        session.commit()
        # The same tool saying the same thing is still a false positive
        again = finding("nikto", nikto, "a.test:443", job_id=2)
        assert add(session, again) == [] and again.triage == "false_positive"
        # Something else about the same cookie isn't, and the job is told
        other = finding("webcheck", "Session cookie without Secure or SameSite: JSESSIONID", job_id=3, severity="unrated")
        assert add(session, other) == ["RB-001"]
        assert other.triage == "new" and other.issue_number == first.issue_number
        # Even once the issue is mixed
        third = finding("nikto", nikto, "a.test:443", job_id=4)
        add(session, third)
        assert third.triage == "false_positive"
    assert "JSESSIONID" in client.get(f"/engagements/{eid}/findings.md").text


def test_other_triage_states_still_carry_over(client):
    eid = make_engagement(client, name="Carries over", scope="a.test")
    with session_scope() as session:
        old = Finding(engagement_id=eid, job_id=1, module="shcheck", target="https://a.test", triage="confirmed",
                      title="Missing security header: Content-Security-Policy")
        session.add(old)
        session.commit()
        issues.attach(session, eid)
        new = Finding(engagement_id=eid, job_id=2, module="nikto", target="a.test:443",
                      title="Suggested security header missing: content-security-policy.")
        session.add(new)
        session.commit()
        issues.attach(session, eid, [new])
        assert new.triage == "confirmed"


SAME = [
    (("nikto", "Suggested security header missing: content-security-policy.", "a.test:443", ""),
     ("shcheck", "Missing security header: Content-Security-Policy", "https://a.test", "")),
    (("nuclei-network", "SSL Expired", "a.test:993", "Template: expired-ssl"),
     ("testssl", "cert_expirationStatus: expired", "a.test:993", "")),
    (("nuclei-network", "Redis Server - Unauthenticated Access", "a.test:6379", "Template: exposed-redis"),
     ("redis", "Redis: unauthenticated access", "a.test:6379", "")),
    (("nuclei-network", "SMB Signing Not Required", "192.0.2.5:445", "Template: smb-signing"),
     ("nmap", "SMB signing not required", "192.0.2.5", "")),
    (("netexec", "Accessible share: Data", "192.0.2.5:445", ""), ("smb", "Accessible share: Data", "192.0.2.5:445", "")),
]
DIFFERENT = [
    (("nikto", "Directory indexing found.", "a.test:443", "Nikto ID 001 · GET /backup/"),
     ("nikto", "Directory indexing found.", "a.test:443", "Nikto ID 002 · GET /icons/")),
    (("netexec", "Accessible share: Data", "192.0.2.5:445", ""), ("netexec", "Accessible share: IPC$", "192.0.2.5:445", "")),
]


@pytest.mark.parametrize("pair", SAME)
def test_the_same_issue_from_two_tools_is_merged(pair):
    assert len(merge_findings([finding(m, t, target, d, id=n) for n, (m, t, target, d) in enumerate(pair, 1)])) == 1


@pytest.mark.parametrize("pair", DIFFERENT)
def test_different_issues_stay_apart(pair):
    assert len(merge_findings([finding(m, t, target, d, id=n) for n, (m, t, target, d) in enumerate(pair, 1)])) == 2


def test_nikto_26_listings_keep_their_paths(tmp_path):
    result = parse("nikto", tmp_path, {"nikto.json": ("nikto_26.json",)})
    titles = {issue_key(finding("nikto", f.title, f.target, f.detail))[1] for f in result.findings}
    assert {"Directory listing enabled: /icons/", "Directory listing enabled: /backup/",
            "Missing security header: Strict-Transport-Security"} <= titles


# --- F04, F17: session checks ------------------------------------------------------------------

def profile_form(url, **extra):
    return {"name": "User", "applies_to": url, "mode": "headers", "headers": "Cookie: sid=SECRET123", "check_url": url,
            "check_kind": "status", "interval": "0", "on_expiry": "mark", **extra}


def test_session_checks_obey_the_dates_and_the_scope(client, answering):
    url, server = answering()
    future = {"start": (TODAY + timedelta(days=5)).isoformat(), "end": (TODAY + timedelta(days=9)).isoformat()}
    eid = make_engagement(client, name="Not yet", scope=url, **future)
    tried = client.post(f"/engagements/{eid}/auth-test", data=profile_form(url))
    assert tried.status_code == 400 and "hasn't started" in tried.json()["error"]
    saved = client.post(f"/engagements/{eid}/auth", data=profile_form(url)).json()
    assert saved["status"] == "unchecked"
    assert "Engagement hasn&#39;t started" in client.get(f"/engagements/{eid}").text
    checked = client.post(f"/engagements/{eid}/auth/{saved['id']}/check").json()
    assert checked["ok"] is None and "nothing was sent" in checked["text"]
    # Now in its dates, but the target has been taken out of scope
    client.post(f"/engagements/{eid}", data={"name": "Not yet", "kind": "web", "scope": "https://other.example.test",
                                             "start_date": TODAY.isoformat(), "end_date": future["end"]})
    checked = client.post(f"/engagements/{eid}/auth/{saved['id']}/check").json()
    assert checked["ok"] is None and "Not in scope" in checked["text"]
    assert server.count == 0
    with session_scope() as session:
        assert session.exec(select(Activity).where(Activity.engagement_id == eid,
                                                   Activity.action == "auth session check refused")).first()


def test_a_target_that_stops_answering_the_session_check_is_not_clean(client, idle, answering, monkeypatch):
    url, server = answering()
    eid = make_engagement(client, name="Goes quiet", scope=url)
    pid = client.post(f"/engagements/{eid}/auth", data=profile_form(url)).json()["id"]
    real = auth.run_check
    calls = []

    def check(profile, proxy, with_headers=True):
        calls.append(1)
        return real(profile, proxy) if len(calls) == 1 else auth.CheckResult(None, None, "no response", auth.datetime.now())
    monkeypatch.setattr(auth, "run_check", check)
    monkeypatch.setenv("FAKE_FFUF_FIXTURE", "ffuf_empty.json")
    jid = client.post(f"/engagements/{eid}/modules/ffuf/run", data={"target": url, "auth": pid}).json()["job_id"]
    assert wait_for(client, jid) == "finished"
    row = job_row(jid)
    assert row.parse_status == "partial" and "logged-in check got no answer after the scan" in row.summary


# --- F11, F20: scope entries that could mean two things --------------------------------------------

@pytest.mark.parametrize("text", ["203.0.113.10-20", "203.0.113.010", "127.1", "0x7f.1", "10.0.1-3.5", "http://127.1/",
                                  "http://203.0.113.10-20/", "203.0.113.5/24", "2001:db8::5/64", "1234"])
def test_ambiguous_targets_are_refused(text):
    with pytest.raises(ScopeError):
        normalise(text)


@pytest.mark.parametrize("text", ["web-10.example.com", "10-20.example.com", "203.0.113.5/32", "203.0.113.0/24", "xn--p1ai"])
def test_clear_targets_are_accepted(text):
    normalise(text)


def test_a_range_becomes_exactly_its_addresses(client):
    import ipaddress
    covered = [ipaddress.ip_network(part) for part in expand_range("203.0.113.10-20")]
    assert sorted(a for net in covered for a in net) == [ipaddress.ip_address(f"203.0.113.{n}") for n in range(10, 21)]
    assert expand_range("203.0.113.254-203.0.114.1") == ["203.0.113.254/31", "203.0.114.0/31"]
    assert expand_range("web-10.example.com") is None
    for bad in ("203.0.113.20-10", "203.0.113.10-300"):
        with pytest.raises(ScopeError):
            expand_range(bad)
    eid = make_engagement(client, name="A range", scope="203.0.113.10-11")
    assert "203.0.113.10/31" in client.get(f"/engagements/{eid}/edit").text


def test_a_very_large_network_is_confirmed_first(client):
    data = {"name": "Wide", "kind": "infra", "scope": "10.0.0.0/8", "start_date": TODAY.isoformat(),
            "end_date": TODAY.isoformat()}
    asked = client.post("/engagements", data=data, follow_redirects=False)
    assert asked.status_code == 200 and 'name="wide_ok" value="10.0.0.0/8"' in asked.text
    # The tick is for the network it named, not for one typed since
    assert client.post("/engagements", data=data | {"scope": "0.0.0.0/0", "wide_ok": "10.0.0.0/8"},
                       follow_redirects=False).status_code == 200
    done = client.post("/engagements", data=data | {"wide_ok": "10.0.0.0/8"}, follow_redirects=False)
    assert done.status_code == 303
    # Saving it again doesn't ask again
    assert client.post(done.headers["location"], data=data, follow_redirects=False).status_code == 303


def test_an_engagement_from_an_older_runbook_can_still_be_edited(client):
    """Entries that used to be accepted allow nothing now, and don't stop the page or the form from working."""
    from app.models import ScopeEntry
    eid = make_engagement(client, name="Older", scope="a.test")
    with session_scope() as session:
        session.add(ScopeEntry(engagement_id=eid, value="203.0.113.10-11"))
        session.add(Service(engagement_id=eid, job_id=1, host="127.1", port=80, url="http://127.1", in_scope=True))
        session.commit()
    for page in ("", "/services", "/map", "/findings", "/edit"):
        assert client.get(f"/engagements/{eid}{page}").status_code == 200, page
    saved = client.post(f"/engagements/{eid}", follow_redirects=False, data={
        "name": "Older", "kind": "web", "scope": "a.test\n203.0.113.10-11", "start_date": TODAY.isoformat(), "end_date": TODAY.isoformat()})
    assert saved.status_code == 303
    assert "203.0.113.10/31" in client.get(f"/engagements/{eid}/edit").text


# --- F16: default passwords -------------------------------------------------------------------

def test_nuclei_leaves_out_login_attempts_unless_confirmed(client):
    nuclei = get_module("nuclei")
    command = nuclei.build_command("https://a.test", nuclei.resolve_options({}), Context())
    assert command[command.index("-etags") + 1].split(",") == ["dos", "intrusive", "fuzz", "brute", "default-login"]
    eid = make_engagement(client, name="Logins", scope="https://a.test")
    asked = client.post(f"/engagements/{eid}/modules/nuclei/run", data={"target": "https://a.test", "opt_credentials": "include"})
    assert asked.status_code == 400 and "lock accounts" in asked.json()["error"]


# --- F08: one RunBook at a time ---------------------------------------------------------------

def test_a_second_runbook_is_refused_before_it_touches_anything(tmp_path):
    config = tmp_path / "config.toml"
    config.write_text(f'port = 8999\nresults_dir = "{tmp_path}/results"\ndatabase = "{tmp_path}/rb.db"\n'
                      f'logs_dir = "{tmp_path}/logs"\nbackup_dir = "{tmp_path}/backups"\n')
    env = dict(os.environ, RUNBOOK_CONFIG=str(config))
    hold = "from app import instance; instance.acquire(); print('held', flush=True); input()"
    first = subprocess.Popen([sys.executable, "-c", hold], cwd=BASE_DIR, env=env, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
    try:
        assert first.stdout.readline() == "held\n"
        for command in (["-m", "app"], ["-c", "from fastapi.testclient import TestClient; from app.main import app\n"
                                              "with TestClient(app): pass"]):
            second = subprocess.run([sys.executable, *command], cwd=BASE_DIR, env=env, capture_output=True, text=True, timeout=60)
            assert second.returncode != 0 and "RunBook is already running" in second.stderr
        assert not (tmp_path / "rb.db").exists()      # it never got as far as the database
    finally:
        first.communicate("\n", timeout=10)
    # The lock goes with the process, so nothing has to be cleaned up
    assert subprocess.run([sys.executable, "-c", "from app import instance; instance.acquire()"], cwd=BASE_DIR, env=env,
                          timeout=60).returncode == 0


# --- F18: every process a tool starts -----------------------------------------------------------

@pytest.fixture
def execute(client, tmp_path, monkeypatch):
    """Run a shell script as a job's tool. Returns (exit code, seconds)."""
    monkeypatch.setattr("app.jobs.DRAIN_SECONDS", 0.5)
    monkeypatch.setattr("app.jobs.TERM_GRACE", 1.0)

    def start(script):
        began = time.monotonic()
        code = JobRunner()._execute(10 ** 9, ["bash", "-c", script], tmp_path)
        return code, time.monotonic() - began
    return start


def alive(pid_file):
    try:
        os.kill(int(pid_file.read_text()), 0)
    except ProcessLookupError:
        return False
    stat = open(f"/proc/{pid_file.read_text().strip()}/stat").read()
    return stat.rpartition(")")[2].split()[0] != "Z"


def test_a_helper_left_behind_is_stopped(execute, tmp_path):
    code, _ = execute("sleep 60 >/dev/null 2>&1 & echo $! > helper; echo finished")
    assert code == 0 and not alive(tmp_path / "helper")
    assert "finished" in (tmp_path / "stdout.log").read_text()


def test_a_helper_that_keeps_the_terminal_open_does_not_hold_the_job(execute, tmp_path):
    code, seconds = execute("sleep 60 & echo $! > helper; echo finished")
    assert code == 0 and seconds < 15 and not alive(tmp_path / "helper")


def test_a_long_burst_of_output_is_read_to_the_end(execute, tmp_path):
    execute("seq 1 20000")
    assert (tmp_path / "stdout.log").read_text().rstrip().endswith(" 20000")


def test_an_orphan_is_recognised_whatever_it_is_called():
    proc = subprocess.Popen(["env", "HTTP_PROXY=http://127.0.0.1:8080", "sleep", "60"], start_new_session=True)
    try:
        started = process_started(proc.pid)
        command = ["env", "HTTP_PROXY=http://127.0.0.1:8080", "droopescan"]
        assert started and _process_matches(proc.pid, command, started)
        assert not _process_matches(proc.pid, command, started + "0")      # a later process with the same number
    finally:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
    assert not _process_matches(proc.pid, command, started)


def test_a_job_over_the_time_limit_is_stopped(client, idle, monkeypatch):
    monkeypatch.setenv("FAKE_DELAY", "0.5")
    monkeypatch.setenv("FAKE_LINES", "60")
    assert client.post("/settings/time-limit", data={"value": "3"}).status_code == 400
    eid = make_engagement(client, name="Slow", scope="192.0.2.77")
    jid = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "192.0.2.77"}).json()["job_id"]
    assert until(lambda: jid in runner.running_jobs())
    with session_scope() as session:
        job = session.get(Job, jid)
        job.started_at -= timedelta(hours=2)
        session.add(job)
        session.commit()
    try:
        assert not runner.enforce_time_limit()        # off by default
        assert client.post("/settings/time-limit", data={"value": "1"}).status_code == 200
        assert wait_for(client, jid) == "stopped"
        assert "longer than the 1-hour limit" in job_row(jid).summary
    finally:
        client.post("/settings/time-limit", data={"value": "0"})


# --- F23, F26, F27: the pages -------------------------------------------------------------------

def test_discovery_runs_on_every_host_in_scope(client, idle):
    eid = make_engagement(client, name="Many hosts", scope="192.0.2.81\n192.0.2.82\n192.0.2.96/28\nhttps://only.example.test")
    assert "Run on all 3 hosts and networks in scope" in client.get(f"/engagements/{eid}").text
    res = client.post(f"/engagements/{eid}/modules/nmap/run-all", data={"expected_count": "3"})
    assert res.status_code == 200 and res.json()["count"] == 3
    with session_scope() as session:
        assert {session.get(Job, j).target for j in res.json()["job_ids"]} == {"192.0.2.81", "192.0.2.82", "192.0.2.96/28"}


def test_services_page_says_when_services_are_hidden(client):
    eid = make_engagement(client, name="All gone", scope="192.0.2.0/24", kind="infra")
    with session_scope() as session:
        session.add(Service(engagement_id=eid, job_id=1, host="192.0.2.5", port=22, name="ssh", gone_job=1))
        session.commit()
    page = client.get(f"/engagements/{eid}/services").text
    assert "No services discovered yet" not in page and "1 service was found earlier" in page
    assert '<button type="submit" class="chip on" name="proto" value="all" aria-pressed="true">' in page
    assert "discovered" not in client.get(f"/engagements/{eid}/services?proto=all&proto=udp").text.split("tab-hint")[0][-200:]


def test_each_triage_menu_is_named_after_its_issue(client):
    eid = make_engagement(client, name="Names", scope="a.test")
    with session_scope() as session:
        session.add(Finding(engagement_id=eid, job_id=1, module="nuclei", target="https://a.test", title="Something", severity="low"))
        session.commit()
    page = client.get(f"/engagements/{eid}/findings").text
    for what in ("Triage of", "Retest of", "Notes on"):
        assert f'aria-label="{what} RB-001 Something"' in page
    assert 'aria-current="true" title="Shown. Select to hide low"' in page


# --- F29, F30, F31, F32 ----------------------------------------------------------------------------

def test_only_a_flag_that_is_deprecated_is_called_deprecated():
    assert not flag_deprecated("-k", "  -k, --deprecated      Display deprecated headers\n")
    for text in ("  -x   use a proxy (deprecated)", "  -x   DEPRECATED: use -p", "  -x   this is deprecated", "  -x  [DEPRECATED] proxy",
                 "  -x   deprecated, use -p"):
        assert flag_deprecated("-x", text), text


def test_mssql_is_offered_sql_browser(client, monkeypatch, tmp_path):
    monkeypatch.setattr("modules.mssql.udp_blocked", lambda: [])
    eid = make_engagement(client, name="SQL Browser", scope="192.0.2.0/24", kind="infra")
    with session_scope() as session:
        session.add(Service(engagement_id=eid, job_id=1, host="192.0.2.5", port=1434, protocol="udp", name="ms-sql-m", method="probed"))
        session.commit()
    preview = client.get(f"/engagements/{eid}/modules/mssql/preview", params={"target": "192.0.2.5:1434"}).json()
    assert "-sU" in preview["command"] and "runbook-sql-browser.nse" in preview["command"] and "ms-sql" not in preview["command"]
    xml = ('<nmaprun><host><ports><port protocol="udp" portid="1434"><state state="open"/>'
           '<script id="runbook-sql-browser" output="{}"/></port></ports></host><runstats><finished/></runstats></nmaprun>')
    listed = ("instance: ServerName;DB01;InstanceName;SQLEXPRESS;IsClustered;No;Version;15.0.2000.5;tcp;50123&#10;"
              "instance: ServerName;DB01;InstanceName;LOCAL;IsClustered;No;Version;16.0.1000.6")
    result = parse("mssql", tmp_path, {"mssql.xml": xml.format(listed)}, "192.0.2.5:1434")
    assert result.status == "ok" and result.summary.endswith("2 instance(s): SQLEXPRESS (port 50123), LOCAL (no TCP port)")
    assert parse("mssql", tmp_path, {"mssql.xml": xml.format("no reply: TIMEOUT")}, "192.0.2.5:1434").status == "empty"


def test_an_export_without_room_says_so_and_leaves_nothing(client, monkeypatch):
    eid = make_engagement(client, name="No room")
    ok = client.get(f"/engagements/{eid}/export.zip")
    assert ok.status_code == 200 and not list(settings.database.parent.glob(".runbook-export-*"))
    usage = shutil.disk_usage(settings.database.parent)
    monkeypatch.setattr("app.export.shutil.disk_usage", lambda path: usage._replace(free=KEEP_FREE - 1))
    page = client.get(f"/engagements/{eid}/export.zip")
    assert page.url.path.endswith("/findings") and "The export wasn't made" in page.text
    assert not list(settings.database.parent.glob(".runbook-export-*"))


def test_git_ignores_everything_beside_the_database():
    if not (BASE_DIR / ".git").exists() or not shutil.which("git"):
        pytest.skip("not a Git checkout")
    for name in ("runbook.db", "runbook.db.bak-20270101-120000", "runbook.db.lock", "runbook.db-wal", ".runbook-export-x.zip"):
        assert subprocess.run(["git", "check-ignore", "-q", name], cwd=BASE_DIR).returncode == 0, name


def test_run_all_label_names_what_it_covers(client):
    eid = make_engagement(client, name="Labels")
    from app.models import Engagement
    with session_scope() as session:
        engagement = session.get(Engagement, eid)
        assert run_all_label(engagement, get_module("nmap")) == "host"
        assert run_all_label(engagement, get_module("nuclei")) == "web"
        assert run_all_label(engagement, get_module("nuclei-network")) == ""
        assert session.exec(select(AuthProfile).where(AuthProfile.engagement_id == eid)).first() is None
