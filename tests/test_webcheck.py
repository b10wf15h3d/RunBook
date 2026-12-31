"""Web checks: the runbook-webcheck tool against real local test sites, its parser, the module's commands
and scope handling, merging with other tools, and a full run through the web app."""
import json
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from app.core import engagement_folder, queued_job_check
from app.db import session_scope
from app.main import app
from app.merge import issue_key, merge_findings
from app.models import Engagement, Finding, Job
from conftest import FIXTURES, ROOT
from modules.base import Context, ParseError
from modules.webcheck import module as webcheck
from test_app import findings_text, make_engagement, wait_for
from webcheck_site import Proxy, Site, make_cert

TOOL = str(ROOT / "bin" / "runbook-webcheck")
ALL = "cookies,cors,methods,redirect,hostheader,securitytxt"
pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl for the test site's certificate")


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    return make_cert(tmp_path_factory.mktemp("cert"))


@pytest.fixture(scope="module")
def bad(cert):
    site = Site("bad", cert)
    yield site
    site.close()


@pytest.fixture(scope="module")
def good(cert):
    site = Site("good", cert)
    yield site
    site.close()


@pytest.fixture
def proxy():
    p = Proxy()
    yield p
    p.close()


def katana_file(folder: Path, site: Site, paths=("/api/account", "/api/orders")) -> Path:
    lines = [{"request": {"method": "GET", "endpoint": site.url + p}, "response": {"status_code": 200}} for p in paths]
    lines += [{"request": {"method": "GET", "endpoint": site.url + "/logout"}, "response": {"status_code": 302}},
              {"request": {"method": "GET", "endpoint": site.url + "/search?q=1"}, "response": {"status_code": 200}},
              {"request": {"method": "GET", "endpoint": site.url + "/static/app.js"}, "response": {"status_code": 200}},
              {"request": {"method": "POST", "endpoint": site.url + "/login"}, "response": {"status_code": 302}},
              {"request": {"method": "GET", "endpoint": "https://elsewhere.example.test/x"}, "response": {"status_code": 200}}]
    path = folder / "katana.jsonl"
    path.write_text("\n".join(json.dumps(line) for line in lines) + "\nnot json\n")
    return path


def run_tool(folder: Path, *args) -> tuple[int, dict, str, str]:
    proc = subprocess.run([TOOL, *args, "--rate", "100"], cwd=folder, capture_output=True, text=True, timeout=120)
    data = json.loads((folder / "webcheck.json").read_text()) if (folder / "webcheck.json").exists() else {}
    log = (folder / "webcheck-requests.txt").read_text() if (folder / "webcheck-requests.txt").exists() else ""
    return proc.returncode, data, proc.stdout, log


def titles(data: dict, severity: str | None = None) -> list[str]:
    return [i["title"] for i in data["issues"] if severity is None or i["severity"] == severity]


# --- The tool --------------------------------------------------------------------------------

def test_tool_finds_every_issue_on_a_bad_site(tmp_path, bad):
    pages = katana_file(tmp_path, bad)
    code, data, out, log = run_tool(tmp_path, "--url", bad.url, "--checks", ALL, "--pages-file", str(pages),
                                    "--http-url", bad.http_url, "--exclude", "/logout")
    assert code == 0 and data["status"] == "completed"
    assert set(titles(data, "unrated")) == {
        "Session cookie without Secure, HttpOnly or SameSite: session",
        "Cookie without Secure: csrftoken",
        "__Host- cookie breaks the prefix rules: __Host-id",
        "CORS: any origin is trusted, with credentials (2 endpoints)",
        "TRACE method enabled (request echoed)",
        "HTTP not redirected to HTTPS",
        "Host header is reflected in the Location header",
        "X-Forwarded-Host header is reflected in the page",
    }
    assert set(titles(data, "info")) == {"Cookies set (4)", "HTTP methods allowed: GET, POST, OPTIONS, TRACE, PUT",
                                        "No security.txt"}
    # A cookie being deleted (Max-Age=0) isn't flagged or listed.
    assert "old" not in json.dumps(data["issues"])
    cors = next(i for i in data["issues"] if i["title"].startswith("CORS"))
    assert "/api/account, /api/orders" in cors["detail"] and cors["requests"]
    # Every issue points at requests in the log.
    for issue in data["issues"]:
        for n in issue["requests"]:
            assert f"### #{n} " in log
    assert "Access-Control-Allow-Credentials: true" in log
    assert "[pages] left out: 1 query string, 1 static file, 1 excluded, 1 not GET, 1 outside target" in out


def test_tool_stays_on_the_target_and_never_sends_unsafe_requests(tmp_path, bad):
    pages = katana_file(tmp_path, bad)
    run_tool(tmp_path, "--url", bad.url, "--checks", ALL, "--pages-file", str(pages), "--http-url", bad.http_url,
             "--exclude", "/logout")
    methods = {m for m, _, _ in bad.seen}
    assert methods <= {"GET", "OPTIONS", "TRACE"}
    paths = {p for _, p, _ in bad.seen}
    assert "/logout" not in paths and "/search?q=1" not in paths and "/static/app.js" not in paths
    assert not bad.https.logged_out


def test_tool_on_a_good_site_raises_nothing_to_rate(tmp_path, good):
    code, data, out, _ = run_tool(tmp_path, "--url", good.url, "--checks", ALL, "--http-url", good.http_url)
    assert code == 0
    assert titles(data, "unrated") == []
    assert set(titles(data, "info")) == {"Cookies set (2)", "HTTP methods allowed: GET, POST"}
    passed = {p["check"] for p in data["passed"]}
    assert {"cors", "methods", "redirect", "hostheader", "securitytxt"} <= passed
    assert "301 to https://" in out and data["inconclusive"] == []


def test_tool_sends_everything_through_the_proxy(tmp_path, bad, proxy):
    code, data, _, log = run_tool(tmp_path, "--url", bad.url, "--checks", "cookies,methods,redirect",
                                  "--http-url", bad.http_url, "--proxy", proxy.url)
    assert code == 0 and data["proxy"] == proxy.url
    https_port = urlsplit(bad.url).port
    connects = [t for m, t in proxy.requests if m == "CONNECT"]
    plain = [t for m, t in proxy.requests if m != "CONNECT"]
    assert connects and all(t == f"127.0.0.1:{https_port}" for t in connects)
    assert plain == [bad.http_url + "/"] or plain == [bad.http_url]
    assert f"Proxy: {proxy.url}" in log


def test_supplied_headers_are_never_written_out(tmp_path, bad):
    code, data, out, log = run_tool(tmp_path, "--url", bad.url, "--checks", "methods", "-H", "Cookie: sessionid=S3CR3T-VALUE")
    assert code == 0
    # TRACE echoes the Cookie header back, so the value is in the response; it must be replaced everywhere.
    assert "TRACE method enabled (request echoed, including the Cookie header)" in titles(data)
    for text in (json.dumps(data), out, log):
        assert "S3CR3T-VALUE" not in text
    assert "«-H Cookie»" in log
    assert any(h.get("Cookie") == "sessionid=S3CR3T-VALUE" for _, _, h in bad.seen)   # but it was sent


def test_target_beneath_the_root_skips_root_checks(tmp_path, bad):
    code, data, _, _ = run_tool(tmp_path, "--url", bad.url + "/app", "--checks", "securitytxt,redirect")
    assert code == 0 and data["issues"] == []
    assert {s["check"] for s in data["skipped"]} == {"securitytxt", "redirect"}


def test_unreachable_target(tmp_path):
    code, data, out, _ = run_tool(tmp_path, "--url", "https://127.0.0.1:1", "--timeout", "3")
    assert code == 3 and data["status"] == "unreachable" and "Couldn't reach" in out


def test_tool_refuses_bad_arguments(tmp_path, bad):
    for args in (["--url", "ftp://x"], ["--url", bad.url, "--checks", "everything"],
                 ["--url", bad.url, "--http-url", "http://elsewhere.example.test"],
                 ["--url", bad.url, "-H", "no colon here"]):
        proc = subprocess.run([TOOL, *args], cwd=tmp_path, capture_output=True, text=True, timeout=30)
        assert proc.returncode == 2, args


# --- The parser ------------------------------------------------------------------------------

def parse_fixture(tmp_path, text: str):
    (tmp_path / "webcheck.json").write_text(text)
    return webcheck.parse(tmp_path, "https://portal.example.test")


def test_parser_reads_a_real_run(tmp_path):
    result = parse_fixture(tmp_path, (FIXTURES / "webcheck.json").read_text())
    assert result.status == "ok"
    assert result.summary == "8 issues to rate · 3 pages, 25 requests"
    by_title = {f.title: f for f in result.findings}
    cors = by_title["CORS: any origin is trusted, with credentials (2 endpoints)"]
    assert cors.severity == "unrated" and cors.target == "https://portal.example.test/api/account"
    assert "Evidence: webcheck-requests.txt, requests #" in cors.detail and cors.raw_file == "webcheck-requests.txt"
    assert by_title["HTTP not redirected to HTTPS"].target == "http://portal.example.test"
    assert by_title["No security.txt"].severity == "info"


def test_parser_reports_inconclusive_and_skipped_checks(tmp_path):
    data = json.loads((FIXTURES / "webcheck.json").read_text())
    data["issues"] = [i for i in data["issues"] if i["check"] != "cors"]
    data["inconclusive"] = [{"check": "cors", "url": "https://portal.example.test/api", "reason": "timed out", "requests": [9]}]
    data["skipped"] = [{"check": "redirect", "reason": "not in scope"}]
    result = parse_fixture(tmp_path, json.dumps(data))
    assert "inconclusive: CORS" in result.summary and "skipped: HTTP to HTTPS redirect" in result.summary
    finding = next(f for f in result.findings if f.title == "CORS check inconclusive")
    assert finding.severity == "info" and "timed out (request #9)" in finding.detail


def test_parser_never_reports_a_clean_result_it_cannot_confirm(tmp_path):
    with pytest.raises(ParseError):
        parse_fixture(tmp_path, "{not json")
    with pytest.raises(ParseError):
        parse_fixture(tmp_path, json.dumps({"tool": "something-else", "status": "completed"}))
    with pytest.raises(ParseError):
        parse_fixture(tmp_path, json.dumps({"tool": "runbook-webcheck", "status": "running"}))
    with pytest.raises(ParseError):
        parse_fixture(tmp_path, json.dumps({"tool": "runbook-webcheck", "status": "completed"}))
    with pytest.raises(ParseError):
        (tmp_path / "webcheck.json").unlink()
        webcheck.parse(tmp_path, "https://portal.example.test")
    # Completed, but no check reported anything: not a clean result.
    empty = {"tool": "runbook-webcheck", "status": "completed", "issues": [], "inconclusive": [], "skipped": [],
             "passed": [], "pages": ["https://portal.example.test/"], "requests": 1}
    assert parse_fixture(tmp_path, json.dumps(empty)).status == "empty"
    down = {"tool": "runbook-webcheck", "status": "unreachable", "error": "Connection refused"}
    result = parse_fixture(tmp_path, json.dumps(down))
    assert result.status == "empty" and "Couldn't reach the target (Connection refused)" in result.summary


# --- The module ------------------------------------------------------------------------------

def opts(**changes):
    values = webcheck.resolve_options({}, use_defaults=True)
    values.update(changes)
    return values


def test_command_with_crawl_redirect_and_proxy():
    full = opts(hostheader="on")
    ctx = Context(proxy="http://127.0.0.1:8080", crawl_file="/r/katana/job6/katana.jsonl", crawl_job=6,
                  allowed=lambda url: url == "http://portal.example.test")
    cmd = webcheck.build_command("https://portal.example.test", full, ctx)
    assert cmd == ["runbook-webcheck", "--url", "https://portal.example.test",
                   "--checks", "cookies,cors,methods,redirect,securitytxt,hostheader",
                   "--pages-file", "/r/katana/job6/katana.jsonl", "--max-pages", "25",
                   "--exclude", "/logout,/logoff,/signout,/sign-out,/log-out", "--cors-origins", "all",
                   "--http-url", "http://portal.example.test", "--proxy", "http://127.0.0.1:8080",
                   "--rate", "2", "--json", "webcheck.json", "--log", "webcheck-requests.txt"]
    assert webcheck.command_targets(cmd) == ["http://portal.example.test"]
    assert any("Katana job #6" in n for n in webcheck.notes("https://portal.example.test", opts(), ctx))


def test_command_without_crawl_or_http_scope():
    ctx = Context()
    target = "https://portal.example.test/app"
    cmd = webcheck.build_command(target, opts(pages="katana100", checks="all"), ctx)
    assert "--pages-file" not in cmd and "--http-url" not in cmd and "--proxy" not in cmd
    assert webcheck.command_targets(cmd) == []
    notes = " ".join(webcheck.notes(target, opts(pages="katana100"), ctx))
    assert "No finished Katana crawl covers this target" in notes
    assert "http://portal.example.test isn't in scope" in notes and "only checked when the target is the site root" in notes
    only = webcheck.build_command(target, opts(checks="cookies", hostheader="off"), ctx)
    assert only[only.index("--checks") + 1] == "cookies" and "--cors-origins" not in only


def test_gentle_defaults():
    values = webcheck.resolve_options({}, use_defaults=True)
    assert values["rate"] == "2" and values["hostheader"] == "off"
    assert "hostheader" not in webcheck.checks(values)


def test_tool_check_finds_every_flag():
    from app.toolcheck import check_tool
    status = check_tool(webcheck)
    assert status.installed and status.version == "runbook-webcheck 1.0" and status.missing_flags == []


# --- Merging ---------------------------------------------------------------------------------

def F(module, title, target="https://portal.example.test/", severity="unrated", job_id=1):
    return Finding(engagement_id=0, job_id=job_id, module=module, title=title, target=target, severity=severity)


def test_merges_with_nikto_and_nuclei():
    cookie = [F("webcheck", "Session cookie without Secure, HttpOnly or SameSite: PHPSESSID"),
              F("nikto", "/: Cookie PHPSESSID created without the httponly flag.", "portal.example.test:443", job_id=2),
              F("nikto", "/: Cookie PHPSESSID created without the secure flag.", "portal.example.test:443", job_id=2)]
    trace = [F("webcheck", "TRACE method enabled (request echoed)"),
             F("nikto", "/: HTTP TRACE method is active which suggests the host is vulnerable to XST.",
               "portal.example.test:443", job_id=2)]
    assert {issue_key(f) for f in cookie} == {("cookie-flags:phpsessid", "Cookie without security flags: PHPSESSID")}
    assert {issue_key(f) for f in trace} == {("trace-enabled", "TRACE method enabled")}
    other = F("webcheck", "Cookie without Secure: lang")
    issues = merge_findings(cookie + trace + [other])
    assert [len(i.findings) for i in issues] == [3, 2, 1]
    assert issues[0].title == "Cookie without security flags: PHPSESSID"


# --- Through the app -------------------------------------------------------------------------

@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def test_full_run_through_the_app(client, bad):
    port = urlsplit(bad.url).port
    target = f"https://127.0.0.1:{port}"
    eid = make_engagement(client, name="Web checks run", scope=f"127.0.0.1\n{target}")
    # A finished Katana crawl of the target: Web checks uses the endpoints it found.
    with session_scope() as session:
        job = Job(engagement_id=eid, module="katana", target=target, status="finished")
        session.add(job)
        session.commit()
        folder = engagement_folder(session.get(Engagement, eid)) / "katana" / f"2026-01-01_000000_job{job.id}"
        folder.mkdir(parents=True)
        katana_file(folder, bad)
        job.folder = str(folder)
        session.add(job)
        session.commit()
        crawl_id = job.id
    preview = client.get(f"/engagements/{eid}/modules/webcheck/preview", params={"target": target}).json()
    assert "--pages-file" in preview["command"] and f"Katana job #{crawl_id}" in json.dumps(preview)
    # http://127.0.0.1 is in scope (an IP entry), so the redirect check is included and checked.
    assert "--http-url http://127.0.0.1" in preview["command"]
    res = client.post(f"/engagements/{eid}/modules/webcheck/run", data={"target": target, "opt_rate": "10", "opt_hostheader": "on"})
    assert res.status_code == 200, res.text
    job_id = res.json()["job_id"]
    assert wait_for(client, job_id, timeout=60) == "finished"
    page = client.get(f"/jobs/{job_id}").text
    # Port 80 on 127.0.0.1 has nothing listening, so the redirect check finds plain HTTP isn't offered.
    assert "7 issues to rate · the target answered 200 · 3 pages" in page and "webcheck-requests.txt" in page
    text = findings_text(client, eid)
    assert "CORS: any origin is trusted, with credentials (2 endpoints)" in text
    assert "TRACE method enabled" in text and "Cookie without security flags: session" not in text   # one source: own title
    with session_scope() as session:
        job = session.get(Job, job_id)
        assert (Path(job.folder) / "webcheck-requests.txt").exists() and (Path(job.folder) / "webcheck.json").exists()


def test_redirect_url_out_of_scope_is_left_out_and_refused_at_start(client, bad):
    port = urlsplit(bad.url).port
    target = f"https://127.0.0.1:{port}"
    eid = make_engagement(client, name="Web checks scope", scope=target)
    preview = client.get(f"/engagements/{eid}/modules/webcheck/preview", params={"target": target}).json()
    assert "--http-url" not in preview["command"]
    assert "http://127.0.0.1 isn't in scope" in json.dumps(preview)
    # A queued job whose command reaches outside scope (e.g. scope edited while it waited) is refused.
    with session_scope() as session:
        engagement = session.get(Engagement, eid)
        command = webcheck.build_command(target, opts(), Context(allowed=lambda u: True))
        assert "--http-url" in command
        reason = queued_job_check(session, engagement, webcheck, target, command)
    assert reason.startswith("http://127.0.0.1: Not in scope")


@pytest.fixture
def awkward():
    """A site that redirects /away to another host and drops every other connection without an answer."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.seen.append((self.headers["Host"], self.path))
            if self.path.startswith("/away"):
                self.send_response(302)
                self.send_header("Location", f"http://localhost:{self.server.server_port}/elsewhere")
                self.end_headers()
            else:
                self.connection.close()
        do_OPTIONS = do_TRACE = do_GET

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.seen = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()


def test_a_site_that_drops_connections_is_never_clean(tmp_path, awkward):
    run_tool(tmp_path, "--url", f"http://127.0.0.1:{awkward.server_port}", "--checks", ALL)
    try:
        result = webcheck.parse(tmp_path, f"http://127.0.0.1:{awkward.server_port}")
    except ParseError:
        return
    assert result.status != "ok" and awkward.seen, result.summary


def test_a_redirect_to_another_host_is_not_followed(tmp_path, awkward):
    run_tool(tmp_path, "--url", f"http://127.0.0.1:{awkward.server_port}/away", "--checks", ALL)
    # The site sees any request that follows the redirect, because localhost is this machine too
    assert awkward.seen and all(path.startswith("/away") for _, path in awkward.seen), awkward.seen
