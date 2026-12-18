"""httpx screenshots (-ss).

tests/fixtures/httpx_screenshot.jsonl was built from httpx's source, not captured: the existing real
sample plus the fields httpx adds with -ss (screenshot_path, screenshot_path_rel, stored_response_path,
see runner/types.go and runner/runner.go). Screenshots go to <-srd>/screenshot/<host>/<hash>.png, with
":" in the host replaced by "_". The stand-in httpx writes a PNG wherever the sample says.
"""
import json
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import modules.httpx as httpx_mod
from app import toolcheck
from app.main import app
from modules.base import Context
from modules.httpx import module as httpx
from test_app import make_engagement, wait_for

FIXTURES = Path(__file__).resolve().parent / "fixtures"
SS_FLAGS = ["-ss", "-system-chrome", "-esb", "-ehb", "-srd", "output"]


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def with_chromium(monkeypatch):
    """Chromium is installed, whatever this machine has. The stand-in httpx doesn't use it."""
    monkeypatch.setattr(httpx_mod, "chrome_path", lambda: "/usr/bin/chromium")


@pytest.fixture
def no_chromium(monkeypatch):
    monkeypatch.setattr(httpx_mod, "chrome_path", lambda: None)


def test_screenshot_option_and_command():
    off = httpx.resolve_options({}, production=False)
    assert off["screenshot"] == "off" and "-ss" not in httpx.build_command("h", off, Context())
    assert httpx.resolve_options({}, production=True)["screenshot"] == "off"
    on = httpx.resolve_options({"screenshot": "on"}, production=False)
    cmd = httpx.build_command("h", on, Context(proxy="http://127.0.0.1:8080"))
    # -system-chrome stops httpx downloading a browser; the proxy applies to the browser too
    assert cmd[cmd.index("-ss"):cmd.index("-ss") + 6] == SS_FLAGS and "-proxy" in cmd
    assert cmd[-4:] == ["-duc", "-j", "-o", "httpx.jsonl"]


def test_screenshots_blocked_without_chromium(no_chromium):
    assert httpx.blocked({"screenshot": "on"}) == [
        "Screenshots need Chromium, which isn't installed. Install it from Tool check "
        "(or: sudo apt install chromium), or turn screenshots off."]
    assert httpx.blocked({"screenshot": "off"}) == []


def screenshot_folder(tmp_path):
    shutil.copy(FIXTURES / "httpx_screenshot.jsonl", tmp_path / "httpx.jsonl")
    (tmp_path / "command.txt").write_text("httpx-toolkit -u x -ss -system-chrome -esb -ehb -srd output -j\n")
    for line in (FIXTURES / "httpx_screenshot.jsonl").read_text().splitlines():
        rel = json.loads(line).get("screenshot_path_rel")
        if rel:
            (tmp_path / "output" / "screenshot" / rel).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / "output" / "screenshot" / rel).write_bytes(b"\x89PNG")
    return tmp_path


def test_parse_links_screenshots(tmp_path):
    r = httpx.parse(screenshot_folder(tmp_path), "portal.example.test")
    shots = {p.url: p.screenshot for p in r.probes if p.live}
    assert shots["https://portal.example.test"].startswith("output/screenshot/portal.example.test/")
    assert shots["http://portal.example.test:3000"] == ""
    assert r.summary == "3 live web service(s), 1 not answering HTTP, 2 screenshot(s) (1 not taken)"
    detail = next(f.detail for f in r.findings if f.target == "http://portal.example.test:3000")
    assert "Screenshot: not taken" in detail


def test_parse_ignores_missing_or_outside_screenshots(tmp_path):
    folder = screenshot_folder(tmp_path)
    shutil.rmtree(folder / "output")                       # httpx reported files that aren't there
    lines = (folder / "httpx.jsonl").read_text().splitlines()
    first = json.loads(lines[0])
    first["screenshot_path_rel"] = "../../../../etc/passwd"
    first["screenshot_path"] = "/etc/passwd"
    (folder / "httpx.jsonl").write_text("\n".join([json.dumps(first)] + lines[1:]) + "\n")
    r = httpx.parse(folder, "portal.example.test")
    assert all(p.screenshot == "" for p in r.probes)
    assert "0 screenshot(s) (3 not taken)" in r.summary


def test_without_screenshots_nothing_changes(tmp_path):
    shutil.copy(FIXTURES / "httpx.jsonl", tmp_path / "httpx.jsonl")
    r = httpx.parse(tmp_path, "portal.example.test")
    assert "screenshot" not in r.summary and all("Screenshot" not in f.detail for f in r.findings)


def test_screenshot_job_end_to_end(client, with_chromium):
    eid = make_engagement(client, name="Screenshots", prod="", nonprod="portal.example.test", kind="infra")
    res = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": "portal.example.test"}).json()
    wait_for(client, res["job_id"])
    res = client.post(f"/engagements/{eid}/modules/httpx/run",
                      data={"target": "portal.example.test", "opt_screenshot": "on"}).json()
    assert wait_for(client, res["job_id"]) == "finished"
    job = client.get(f"/jobs/{res['job_id']}").text
    assert "2 screenshot(s) (1 not taken)" in job and '<div class="panel-title">Screenshots</div>' in job
    link = job.split('class="shot" href="', 1)[1].split('"', 1)[0]
    png = client.get(link)
    assert png.status_code == 200 and png.headers["content-type"] == "image/png" and png.content[:4] == b"\x89PNG"
    page = client.get(f"/engagements/{eid}").text
    services = page.split("Discovered services", 1)[1].split("Findings", 1)[0]
    assert f'href="/jobs/{res["job_id"]}/files/output/screenshot/portal.example.test/' in services
    # Evidence links reach into subfolders, but never out of the job folder
    assert client.get(f"/jobs/{res['job_id']}/files/output/../../../../etc/passwd").status_code == 404
    assert client.get(f"/jobs/{res['job_id']}/files/output").status_code == 404


def test_screenshot_job_refused_without_chromium(client, no_chromium):
    eid = make_engagement(client, name="No Chromium", prod="", nonprod="portal.example.test", kind="infra")
    res = client.post(f"/engagements/{eid}/modules/httpx/run",
                      data={"target": "portal.example.test", "opt_screenshot": "on"})
    assert res.status_code == 400 and "Screenshots need Chromium" in res.json()["error"]
    ok = client.post(f"/engagements/{eid}/modules/httpx/run", data={"target": "portal.example.test"})
    assert ok.status_code == 200
    wait_for(client, ok.json()["job_id"])


def test_tool_check_offers_chromium(client, no_chromium):
    page = client.get("/tools?refresh=1").text
    assert "<strong>Chromium</strong>" in page and "httpx screenshots and Katana" in page
    assert 'action="/tools/install/chromium"' in page
    assert "chromium" in toolcheck.installable_packages()
