"""The CMS scanners (WPScan, droopescan, JoomScan): only offered where WhatWeb or httpx detected their CMS,
their commands, full runs with the stand-in tools, and their parsers on real (or template-built) output."""
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import toolcheck
from app.core import cms_for_target
from app.main import app
from conftest import FIXTURES
from modules.base import ParseError
from modules.droopescan import module as droopescan
from modules.joomscan import module as joomscan, sections
from modules.wpscan import module as wpscan
from test_app import make_engagement, wait_for

CMS_MODULES = ("wpscan", "droopescan", "joomscan")


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def panel(page, module_id):
    return page.split(f'data-module="{module_id}"', 1)[1].split('class="card panel"', 1)[0]


def options_of(panel_html):
    """The targets in a panel's Target dropdown."""
    select = panel_html.split('<select name="target"', 1)[1].split("</select>", 1)[0]
    return [o.split('"', 1)[0] for o in select.split('<option value="')[1:]]


def run(client, eid, module_id, target, **data):
    res = client.post(f"/engagements/{eid}/modules/{module_id}/run", data={"target": target, **data})
    assert res.status_code == 200, res.text
    return res.json()["job_id"], wait_for(client, res.json()["job_id"])


def parse_fixture(module, fixture, target="https://blog.example.test"):
    import tempfile
    folder = Path(tempfile.mkdtemp())
    shutil.copy(FIXTURES / fixture, folder / (module.stdout_file or "wpscan.json"))
    return module.parse(folder, target)


@pytest.fixture(scope="module")
def blog(client):
    """A web engagement where WhatWeb found WordPress at https://blog.example.test/wp/ (after a redirect)."""
    eid = make_engagement(client, name="CMS blog", prod="", nonprod="blog.example.test",
                          proxy="http://127.0.0.1:8080")
    return eid


def test_cms_modules_wait_for_detection(client, blog):
    page = client.get(f"/engagements/{blog}").text
    # On a web engagement, CMS scanners with nothing detected are listed in the CMS section, not shown as panels.
    assert "Run WhatWeb or httpx first. Each CMS scanner is offered where its CMS is detected." in page
    for module_id in CMS_MODULES:
        assert f'data-module="{module_id}"' not in page
        assert f'data-undetected="{module_id}"' in page
    assert "WPScan: no WordPress detected by WhatWeb or httpx yet" in page
    assert "droopescan: no Drupal, SilverStripe or Moodle detected by WhatWeb or httpx yet" in page
    res = client.post(f"/engagements/{blog}/modules/wpscan/run", data={"target": "https://blog.example.test"})
    assert res.status_code == 400 and "Run WhatWeb or httpx" in res.json()["error"]


def test_whatweb_detection_offers_wpscan(client, blog, monkeypatch):
    monkeypatch.setenv("FAKE_WHATWEB_FIXTURE", "whatweb_wordpress.json")
    _, status = run(client, blog, "whatweb", "https://blog.example.test")
    assert status == "finished"
    page = client.get(f"/engagements/{blog}").text
    offered = options_of(panel(page, "wpscan"))
    # The target WhatWeb ran on, and the page it found WordPress on, but not plain http://
    assert offered == ["https://blog.example.test", "https://blog.example.test/wp"]
    assert "WordPress (WhatWeb)" in panel(page, "wpscan")
    for other in ("droopescan", "joomscan"):
        assert f'data-undetected="{other}"' in page and f'data-module="{other}"' not in page
    assert "Detected: WordPress (WhatWeb)" in page
    bad = client.post(f"/engagements/{blog}/modules/wpscan/run", data={"target": "http://blog.example.test"})
    assert bad.status_code == 400


def test_wpscan_command_and_run(client, blog, monkeypatch):
    preview = client.get(f"/engagements/{blog}/modules/wpscan/preview",
                         params={"target": "https://blog.example.test", "reset": "1"}).json()
    cmd = preview["command"]
    assert cmd.startswith("wpscan --url https://blog.example.test --format json --output wpscan.json --no-banner")
    assert "--update" in cmd.split() and "--enumerate p,t,tt,cb,dbe,bf,u1-50,m1-100" in cmd
    assert "--detection-mode mixed" in cmd and "--plugins-detection mixed --themes-detection mixed" in cmd
    assert "--disable-tls-checks" in cmd
    assert "--proxy http://127.0.0.1:8080" in cmd and "--api-token" not in cmd
    monkeypatch.setenv("FAKE_EXIT", "5")      # WPScan's "finished, vulnerabilities found"
    job_id, status = run(client, blog, "wpscan", "https://blog.example.test", expected_command=cmd)
    assert status == "finished"
    job = client.get(f"/jobs/{job_id}").text
    assert "WordPress 6.2.1, 3 theme(s)/plugin(s), 2 known vulnerability(ies)" in job
    findings = client.get(f"/engagements/{blog}/findings", params={"sev": "critical,high,medium,low,unrated,info"}).text
    assert "Contact Form 7 &lt; 5.3.2 - Unrestricted File Upload" in findings and "sev-critical" in findings
    assert "2 WordPress user(s) enumerated" in findings


def test_wpscan_needs_its_database(client, blog, monkeypatch):
    import modules.wpscan as wp
    monkeypatch.setattr(wp, "wpscan_db_present", lambda: False)
    preview = client.get(f"/engagements/{blog}/modules/wpscan/preview",
                         params={"target": "https://blog.example.test", "opt_update": "no"}).json()
    assert preview["blocked"] and "database hasn't been downloaded" in preview["blocked"][0]
    res = client.post(f"/engagements/{blog}/modules/wpscan/run",
                      data={"target": "https://blog.example.test", "opt_update": "no"})
    assert res.status_code == 400
    ok = client.get(f"/engagements/{blog}/modules/wpscan/preview",
                    params={"target": "https://blog.example.test", "opt_update": "yes"}).json()
    assert not ok["blocked"] and "--update" in ok["command"].split()


def test_wpscan_production_defaults(client):
    eid = make_engagement(client, name="CMS prod", prod="blog.example.test", nonprod="")
    import os
    os.environ["FAKE_WHATWEB_FIXTURE"] = "whatweb_wordpress.json"
    try:
        _, status = run(client, eid, "whatweb", "https://blog.example.test")
    finally:
        del os.environ["FAKE_WHATWEB_FIXTURE"]
    preview = client.get(f"/engagements/{eid}/modules/wpscan/preview",
                         params={"target": "https://blog.example.test", "reset": "1"}).json()
    assert preview["production"]
    for part in ("--enumerate p,t,u", "--detection-mode passive", "--plugins-detection passive", "--throttle 500"):
        assert part in preview["command"]


@pytest.fixture(scope="module")
def cms_host(client):
    """An engagement where httpx found Joomla on https://cms.example.test and Drupal on :8080."""
    import os
    eid = make_engagement(client, name="CMS host", prod="", nonprod="cms.example.test", proxy="http://127.0.0.1:8080")
    os.environ["FAKE_HTTPX-TOOLKIT_FIXTURE"] = "httpx_cms.jsonl"
    try:
        _, status = run(client, eid, "httpx", "cms.example.test")
        assert status == "finished"
    finally:
        del os.environ["FAKE_HTTPX-TOOLKIT_FIXTURE"]
    return eid


def test_httpx_detection_offers_joomscan_and_droopescan(client, cms_host):
    page = client.get(f"/engagements/{cms_host}").text
    assert options_of(panel(page, "joomscan")) == ["https://cms.example.test"]
    assert options_of(panel(page, "droopescan")) == ["http://cms.example.test:8080"]
    assert "Joomla (httpx)" in panel(page, "joomscan") and "Drupal (httpx)" in panel(page, "droopescan")
    assert 'data-undetected="wpscan"' in page and 'data-module="wpscan"' not in page


def test_droopescan_uses_detected_cms_and_proxy(client, cms_host):
    preview = client.get(f"/engagements/{cms_host}/modules/droopescan/preview",
                         params={"target": "http://cms.example.test:8080", "reset": "1"}).json()
    assert preview["command"] == ("env HTTP_PROXY=http://127.0.0.1:8080 HTTPS_PROXY=http://127.0.0.1:8080 droopescan "
                                  "scan drupal --url http://cms.example.test:8080 --enumerate a --number 1000 "
                                  "--threads 4 --output json --hide-progressbar")
    job_id, status = run(client, cms_host, "droopescan", "http://cms.example.test:8080",
                         expected_command=preview["command"])
    assert status == "finished"
    assert "2 module(s), 0 theme(s), 2 interesting URL(s)" in client.get(f"/jobs/{job_id}").text
    raw = client.get(f"/jobs/{job_id}/files/droopescan.json").text
    assert "HTTPS_PROXY=http://127.0.0.1:8080" in raw     # the stand-in saw the proxy variables


def test_joomscan_run(client, cms_host, monkeypatch):
    preview = client.get(f"/engagements/{cms_host}/modules/joomscan/preview",
                         params={"target": "https://cms.example.test", "reset": "1"}).json()
    assert preview["command"] == "joomscan --url https://cms.example.test --no-report --proxy=http://127.0.0.1:8080"
    job_id, status = run(client, cms_host, "joomscan", "https://cms.example.test")
    assert status == "finished"
    assert "Joomla 3.9.1, 0 known core vulnerability(ies)" in client.get(f"/jobs/{job_id}").text
    monkeypatch.setenv("FAKE_JOOMSCAN_FIXTURE", "joomscan_down.out")
    job_id, status = run(client, cms_host, "joomscan", "https://cms.example.test")
    job = client.get(f"/jobs/{job_id}").text
    assert "joomscan couldn&#39;t reach the target" in job or "joomscan couldn't reach the target" in job


def test_detection_covers_paths_beneath_it():
    found = {"https://h.test": {"wordpress": {"httpx"}}, "https://h.test/blog": {"drupal": {"WhatWeb"}}}
    assert set(cms_for_target("https://h.test/shop", found)) == {"wordpress"}
    assert set(cms_for_target("https://h.test/blog/x", found)) == {"wordpress", "drupal"}
    assert cms_for_target("http://h.test", found) == {}           # other scheme and port
    assert cms_for_target("https://h.test:8443", found) == {}
    only_blog = {"https://h.test/blog": {"drupal": {"WhatWeb"}}}
    assert cms_for_target("https://h.test", only_blog) == {}      # a path doesn't cover the site root
    assert cms_for_target("https://h.test/blogger", only_blog) == {}


# --- parsers -----------------------------------------------------------------------

def test_wpscan_parser():
    result = parse_fixture(wpscan, "wpscan.json")
    titles = {f.title: f.severity for f in result.findings}
    assert titles["WordPress 6.2.1 (insecure)"] == "unrated"
    assert titles["Contact Form 7 < 5.3.2 - Unrestricted File Upload"] == "critical"     # CVSS 9.8
    assert titles["WordPress < 6.2.2 - Shortcode Execution in User Generated Data"] == "medium"
    assert titles["Upload directory has listing enabled: https://blog.example.test/wp-content/uploads/"] == "unrated"
    assert titles["Headers"] == "info"
    assert titles["Config backup found: https://blog.example.test/wp-config.php.bak"] == "unrated"
    cf7 = next(f for f in result.findings if f.title.startswith("Contact Form 7 <"))
    assert "CVE: CVE-2020-35489" in cf7.detail and "Fixed in: 5.3.2" in cf7.detail


def test_wpscan_parser_edge_cases():
    no_token = parse_fixture(wpscan, "wpscan_notoken.json")
    assert "no API token" in no_token.summary
    assert any(f.title == "WPScan vulnerability data not included" for f in no_token.findings)
    aborted = parse_fixture(wpscan, "wpscan_aborted.json")
    assert aborted.status == "empty" and "does not seem to be running WordPress" in aborted.summary
    with pytest.raises(ParseError):
        parse_fixture(wpscan, "wpscan_malformed.json")


def test_joomscan_parser_on_real_output():
    clean = parse_fixture(joomscan, "joomscan.out", "http://portal.example.test")
    titles = {f.title: f.severity for f in clean.findings}
    assert titles == {"Joomla 3.9.1": "info", "Directory listing enabled": "unrated",
                      "Admin page : http://portal.example.test/administrator/": "info",
                      "Component: com_content": "info", "Component: com_users": "info"}
    vuln = parse_fixture(joomscan, "joomscan_vuln.out", "http://portal.example.test")
    assert "Joomla 3.4.4, 13 known core vulnerability(ies)" in vuln.summary
    sqli = next(f for f in vuln.findings if f.title == "Joomla! 3.2.x < 3.4.4 - SQL Injection")
    assert sqli.severity == "unrated" and "exploit-db.com/exploits/38534" in sqli.detail
    assert parse_fixture(joomscan, "joomscan_down.out").status == "empty"


def test_joomscan_parser_on_output_saved_through_a_terminal():
    """Saved by RunBook's runner from the real joomscan: under a terminal joomscan's own \\r\\n inside a result
    arrives as \\r\\r\\n, which must not split one vulnerability into a finding per line."""
    raw = (FIXTURES / "joomscan_vuln_pty.out").read_bytes()
    assert b"\r\r\n" in raw
    result = parse_fixture(joomscan, "joomscan_vuln_pty.out", "http://portal.example.test")
    assert "Joomla 3.4.4, 13 known core vulnerability(ies)" in result.summary
    assert not any(f.title.startswith(("CVE :", "EDB :", "https://")) for f in result.findings)
    upload = next(f for f in result.findings if f.title == "Joomla! Core Arbitrary File Upload Vulnerability")
    assert "CVE : CVE-2016-9836" in upload.detail


def test_joomscan_without_colours_uses_its_messages():
    import re
    text = re.sub(r"\x1b\[[0-9;]*m", "", (FIXTURES / "joomscan.out").read_text())
    found = {m for _, items in sections(text) for f, m in items if f}
    assert "Joomla 3.9.1" in found and not any("not found" in m or "not detected" in m for m in found)


def test_droopescan_parser():
    result = parse_fixture(droopescan, "droopescan.json", "http://portal.example.test")
    assert [f.title for f in result.findings] == [
        "2 Drupal module(s) found", "Interesting URL: Default changelog file: http://portal.example.test/CHANGELOG.txt",
        "Interesting URL: Default admin: http://portal.example.test/user/login"]
    assert "doesn't check for known vulnerabilities" in result.summary
    assert parse_fixture(droopescan, "droopescan_down.json").status == "empty"
    import tempfile
    folder = Path(tempfile.mkdtemp())
    (folder / "droopescan.json").write_text("something unexpected\n")
    with pytest.raises(ParseError):
        droopescan.parse(folder, "http://x.test")


def test_droopescan_pipx_install_adds_its_fixes():
    commands = toolcheck.install_commands("droopescan")
    assert commands[0][1:] == ["install", "droopescan"]
    assert commands[1][1:] == ["inject", "droopescan", "zombie-imp", "setuptools"]
    assert toolcheck.manual_command("droopescan") == \
        "pipx install droopescan && pipx inject droopescan zombie-imp setuptools"


def test_pipx_install_with_inject_from_tool_check(client, monkeypatch):
    """A pipx tool that needs extra packages: the Install button runs pipx install, then pipx inject."""
    import os
    from app import registry
    from modules.base import Module
    from test_app import wait_for_install

    class Needy(Module):
        id = "needy"
        name = "Needy"
        binary = "needy"
        pipx_package = "needy"
        pipx_inject = ("zombie-imp", "setuptools")
        order = 996

    registry.register(Needy())
    toolcheck.clear_cache()
    monkeypatch.setenv("FAKE_SUDO_DENY", "1")   # pipx needs no sudo
    try:
        client.post("/tools/install/needy")
        assert wait_for_install() == "done"
        lines = toolcheck.installer.lines
        assert any(line.endswith("install needy") for line in lines)
        assert any(line.endswith("inject needy zombie-imp setuptools") for line in lines)
        assert any(line.strip() == "injected package zombie-imp setuptools into venv needy" for line in lines)
    finally:
        registry._modules.pop("needy", None)
        (Path(os.environ["FAKE_INSTALL_DIR"]) / "needy").unlink(missing_ok=True)
        toolcheck.clear_cache()


def test_wpscan_enumeration_off(client, blog):
    preview = client.get(f"/engagements/{blog}/modules/wpscan/preview",
                         params={"target": "https://blog.example.test", "opt_enumerate": "off"}).json()
    parts = preview["command"].split()
    assert "--enumerate" not in parts and "--plugins-detection" not in parts and "--themes-detection" not in parts
    assert "--detection-mode" in parts


def test_wpscan_default_needs_no_token():
    from modules.wpscan import MOST, module
    opts = {o.name: o for o in module.options()}
    assert opts["enumerate"].default == MOST and opts["update"].default == "yes"
    assert not {"vp", "vt"} & set(MOST.split(","))   # vulnerable-only lists are empty without a token
