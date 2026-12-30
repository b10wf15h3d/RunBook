"""Parser tests using saved sample output, including malformed samples to prove the 'parse failed' path."""
import shutil

import pytest

from conftest import FIXTURES
from modules.base import ParseError
from modules.feroxbuster import module as ferox
from modules.nikto import module as nikto
from modules.nmap import module as nmap
from modules.whatweb import module as whatweb


def stage(tmp_path, fixture, name):
    shutil.copy(FIXTURES / fixture, tmp_path / name)
    return tmp_path


def test_nmap(tmp_path):
    result = nmap.parse(stage(tmp_path, "nmap.xml", "nmap.xml"), "portal.example.test")
    assert result.status == "ok"
    urls = sorted(s.url for s in result.services if s.url)
    assert urls == ["http://portal.example.test", "https://portal.example.test",
                    "https://portal.example.test:8443"]
    assert len(result.services) == 5
    assert "5 open port(s), 3 web service(s)" in result.summary
    assert all(f.raw_file == "nmap.txt" for f in result.findings)
    ssh = next(s for s in result.services if s.port == 22)
    assert ssh.product == "OpenSSH" and not ssh.url


def test_nmap_bad(tmp_path):
    with pytest.raises(ParseError):
        nmap.parse(stage(tmp_path, "nmap_malformed.xml", "nmap.xml"), "x")


def test_nmap_cut_short_keeps_the_finished_hosts_and_says_so(tmp_path):
    result = nmap.parse(stage(tmp_path, "nmap_incomplete.xml", "nmap.xml"), "x")
    assert result.status == "partial" and "didn't finish" in result.summary
    assert [(s.host, s.port) for s in result.services] == [("192.0.2.10", 80)] and result.coverage is None


def test_missing_output(tmp_path):
    with pytest.raises(ParseError, match="was not created"):
        nmap.parse(tmp_path, "x")


def test_whatweb(tmp_path):
    result = whatweb.parse(stage(tmp_path, "whatweb.json", "whatweb.json"), "https://portal.example.test")
    assert result.status == "ok"
    titles = [f.title for f in result.findings]
    assert titles[0].startswith("Technologies detected (11)")
    assert "Version disclosed: nginx 1.24.0" in titles
    assert "Version disclosed: JQuery 3.6.0" in titles


def test_whatweb_empty_is_not_clean(tmp_path):
    result = whatweb.parse(stage(tmp_path, "whatweb_empty.json", "whatweb.json"), "x")
    assert result.status == "empty"


def test_whatweb_malformed(tmp_path):
    with pytest.raises(ParseError):
        whatweb.parse(stage(tmp_path, "whatweb_malformed.json", "whatweb.json"), "x")


def test_nikto(tmp_path):
    result = nikto.parse(stage(tmp_path, "nikto.json", "nikto.json"), "https://portal.example.test")
    assert result.status == "ok"
    assert len(result.findings) == 3
    assert all(f.severity == "unrated" for f in result.findings)
    assert "Nikto ID 006682" in result.findings[2].detail


def test_nikto_malformed(tmp_path):
    with pytest.raises(ParseError):
        nikto.parse(stage(tmp_path, "nikto_malformed.json", "nikto.json"), "x")


def test_ferox(tmp_path):
    result = ferox.parse(stage(tmp_path, "ferox.json", "ferox.json"), "https://portal.example.test")
    assert result.status == "ok"
    assert result.findings[0].title == "4 path(s) discovered"
    sensitive = sorted(f.title for f in result.findings[1:])
    assert sensitive == ["Potentially sensitive path: /.git/HEAD", "Potentially sensitive path: /admin"]
    assert "2 potentially sensitive" in result.summary


def test_ferox_malformed(tmp_path):
    with pytest.raises(ParseError):
        ferox.parse(stage(tmp_path, "ferox_malformed.json", "ferox.json"), "x")


def test_ferox_empty_is_not_clean(tmp_path):
    result = ferox.parse(stage(tmp_path, "ferox_empty.json", "ferox.json"), "x")
    assert result.status == "empty"
    assert "may not have completed" in result.summary


# --- testssl.sh ------------------------------------------------------------------
from modules.testssl import module as testssl  # noqa: E402


def test_testssl(tmp_path):
    result = testssl.parse(stage(tmp_path, "testssl.json", "testssl.json"), "https://portal.example.test")
    assert result.status == "ok"
    by_title = {f.title: f for f in result.findings}
    assert by_title["ROBOT: VULNERABLE (NOT ok)"].severity == "critical"
    assert by_title["cipherlist_3DES_IDEA: offered"].severity == "medium"
    assert by_title["TLS1: offered (deprecated)"].severity == "low"
    assert "CVE-2016-2183" in by_title["SWEET32: uses 64 bit block ciphers"].detail
    assert not any(t.startswith(("heartbleed", "TLS1_2", "service", "scanTime")) for t in by_title)
    assert result.summary == "1 critical, 1 medium, 4 low; 6 check(s) OK"
    assert not any(t.startswith("engine_problem") for t in by_title)  # about the scanner, not the target


def test_testssl_malformed(tmp_path):
    with pytest.raises(ParseError):
        testssl.parse(stage(tmp_path, "testssl_malformed.json", "testssl.json"), "x")


def test_testssl_cannot_connect_is_not_clean(tmp_path):
    result = testssl.parse(stage(tmp_path, "testssl_noconnect.json", "testssl.json"), "x")
    assert result.status == "empty"
    assert "Can't connect" in result.summary


# --- Nuclei ----------------------------------------------------------------------
from modules.nuclei import module as nuclei  # noqa: E402


def test_nuclei(tmp_path):
    result = nuclei.parse(stage(tmp_path, "nuclei.jsonl", "nuclei.jsonl"), "https://portal.example.test")
    assert result.status == "ok"
    assert result.summary == "1 high, 1 medium, 2 info"
    by_title = {f.title: f for f in result.findings}
    git = by_title["Git Configuration - Detect"]
    assert git.severity == "medium" and git.target == "https://portal.example.test/.git/config"
    assert "CWE: cwe-200" in git.detail and "CVSS: 5.3" in git.detail
    assert "HTTP Missing Security Headers: strict-transport-security" in by_title
    assert "CVE: cve-2023-44487" in by_title["HTTP/2 Rapid Reset"].detail


def test_nuclei_malformed(tmp_path):
    with pytest.raises(ParseError):
        nuclei.parse(stage(tmp_path, "nuclei_malformed.jsonl", "nuclei.jsonl"), "x")


def test_nuclei_no_results_confirmed(tmp_path):
    (tmp_path / "stdout.log").write_text("[2026-12-17 22:40:00] [INF] No results found. Better luck next time!\n")
    result = nuclei.parse(tmp_path, "x")
    assert result.status == "ok" and result.summary == "Nuclei reported no matches"


def test_nuclei_missing_output_is_not_clean(tmp_path):
    (tmp_path / "stdout.log").write_text("[2026-12-17 22:40:00] [INF] Templates loaded\n")
    result = nuclei.parse(tmp_path, "x")
    assert result.status == "empty"


# --- Katana ----------------------------------------------------------------------
from modules.katana import module as katana  # noqa: E402


def test_katana(tmp_path):
    result = katana.parse(stage(tmp_path, "katana.jsonl", "katana.jsonl"), "https://portal.example.test")
    assert result.status == "ok"
    assert result.summary == ("6 endpoint(s), 2 with parameters, 1 form(s), 1 JS file(s), "
                              "1 potentially sensitive")
    titles = [f.title for f in result.findings]
    assert titles[0] == "6 endpoint(s) discovered"
    params = next(f for f in result.findings if f.title.startswith("2 URL(s) with parameters"))
    assert "https://portal.example.test/search  ?page, q" in params.detail
    assert "Potentially sensitive path: /admin/" in titles


def test_katana_malformed(tmp_path):
    with pytest.raises(ParseError):
        katana.parse(stage(tmp_path, "katana_malformed.jsonl", "katana.jsonl"), "x")


def test_katana_no_output_is_not_clean(tmp_path):
    assert katana.parse(tmp_path, "x").status == "empty"


# --- ffuf ------------------------------------------------------------------------
from modules.ffuf import module as ffuf  # noqa: E402


def test_ffuf(tmp_path):
    result = ffuf.parse(stage(tmp_path, "ffuf.json", "ffuf.json"), "https://portal.example.test")
    assert result.status == "ok"
    assert result.summary == "3 path(s) found, 2 potentially sensitive"
    assert result.findings[0].title == "3 path(s) discovered"
    assert "-> /login" in result.findings[0].detail
    assert sorted(f.title for f in result.findings[1:]) == [
        "Potentially sensitive path: /admin", "Potentially sensitive path: /backup.zip"]


def test_ffuf_completed_with_no_matches(tmp_path):
    result = ffuf.parse(stage(tmp_path, "ffuf_empty.json", "ffuf.json"), "x")
    assert result.status == "ok" and result.summary == "No paths matched"


def test_ffuf_malformed(tmp_path):
    with pytest.raises(ParseError):
        ffuf.parse(stage(tmp_path, "ffuf_malformed.json", "ffuf.json"), "x")


def test_ffuf_no_file_is_not_clean(tmp_path):
    assert ffuf.parse(tmp_path, "x").status == "empty"


# --- shcheck ---------------------------------------------------------------------
from modules.shcheck import module as shcheck  # noqa: E402


def test_shcheck_real_output(tmp_path):
    # shcheck.out was captured from the real shcheck 1.7 against a local test server.
    result = shcheck.parse(stage(tmp_path, "shcheck.out", "shcheck.out"), "http://127.0.0.1:8799")
    assert result.status == "ok"
    assert result.summary == "5 missing, 2 insecure, 3 present; 2 information disclosure header(s)"
    titles = [f.title for f in result.findings]
    assert "Missing security header: X-Frame-Options" in titles
    assert "Insecure Referrer-Policy: unsafe-url sends the full URL to other sites" in titles
    assert "Insecure Content-Security-Policy: allows 'unsafe-inline', 'unsafe-eval'" in titles
    assert "Information disclosure header: Server: nginx/1.24.0" in titles
    assert "Caching headers (1)" in titles
    assert all(f.raw_file == "shcheck.out" for f in result.findings)


def test_shcheck_hsts_max_age_zero(tmp_path):
    result = shcheck.parse(stage(tmp_path, "shcheck_https.out", "shcheck.out"), "https://portal.example.test")
    assert "Insecure Strict-Transport-Security: max-age=0 disables HSTS" in [f.title for f in result.findings]


def test_shcheck_unreachable_is_not_clean(tmp_path):
    # Also captured from the real tool: an error line, then an empty JSON object.
    result = shcheck.parse(stage(tmp_path, "shcheck_unreachable.out", "shcheck.out"), "x")
    assert result.status == "empty" and "unreachable" in result.summary


def test_shcheck_malformed(tmp_path):
    with pytest.raises(ParseError):
        shcheck.parse(stage(tmp_path, "shcheck_malformed.out", "shcheck.out"), "x")


# --- wafw00f (fixtures captured from the real wafw00f 2.4.2) -------------------------
from modules.wafw00f import module as wafw00f  # noqa: E402


def test_wafw00f_detected(tmp_path):
    result = wafw00f.parse(stage(tmp_path, "wafw00f.json", "wafw00f.json"), "http://127.0.0.1:8802")
    assert result.status == "ok"
    assert result.summary == "WAF detected: Cloudflare (Cloudflare Inc.), Generic"
    titles = [f.title for f in result.findings]
    assert titles == ["WAF detected: Cloudflare (Cloudflare Inc.)", "WAF detected: Generic"]
    assert "Request that triggered it:" in result.findings[0].detail


def test_wafw00f_none(tmp_path):
    result = wafw00f.parse(stage(tmp_path, "wafw00f_none.json", "wafw00f.json"), "x")
    assert result.status == "ok" and result.summary.startswith("No WAF detected")
    assert [f.title for f in result.findings] == ["No WAF detected"]


def test_wafw00f_site_down_is_not_clean(tmp_path):
    stage(tmp_path, "wafw00f_down.json", "wafw00f.json")
    stage(tmp_path, "wafw00f_down.stdout.log", "stdout.log")
    result = wafw00f.parse(tmp_path, "x")
    assert result.status == "empty" and "appears to be down" in result.summary


def test_wafw00f_malformed(tmp_path):
    with pytest.raises(ParseError):
        wafw00f.parse(stage(tmp_path, "wafw00f_malformed.json", "wafw00f.json"), "x")


# --- httpx (sample built from httpx's documented JSON fields) -------------------------
from modules.httpx import module as httpx  # noqa: E402


def test_httpx(tmp_path):
    result = httpx.parse(stage(tmp_path, "httpx.jsonl", "httpx.jsonl"), "portal.example.test")
    assert result.status == "ok"
    assert result.summary == "3 live web service(s), 1 not answering HTTP"
    live = {p.url: p for p in result.probes if p.live}
    assert live["https://portal.example.test"].title == "Customer Portal"
    assert live["http://portal.example.test:3000"].tech == "Grafana:10.2.0"
    assert [p.url for p in result.probes if not p.live] == ["https://portal.example.test:8443"]
    titles = [f.title for f in result.findings]
    assert "Web service: HTTP 200 · Customer Portal" in titles
    assert "1 target(s) didn't answer HTTP" in titles
    redirect = next(f for f in result.findings if "301" in f.title)
    assert "Redirects to: https://portal.example.test/" in redirect.detail


def test_httpx_malformed(tmp_path):
    with pytest.raises(ParseError):
        httpx.parse(stage(tmp_path, "httpx_malformed.jsonl", "httpx.jsonl"), "x")


def test_httpx_no_output_is_not_clean(tmp_path):
    assert httpx.parse(tmp_path, "x").status == "empty"
