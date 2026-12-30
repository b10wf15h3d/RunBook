"""The pages in a real browser: no sideways scrolling, no script errors, triage from the keyboard, and small saves.

Skipped unless Playwright and a Chromium are installed: pip install playwright && playwright install chromium"""
import shutil
import socket
import threading
import time

import pytest

sync_playwright = pytest.importorskip("playwright.sync_api").sync_playwright

import uvicorn  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.db import session_scope  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Finding, Job, Service  # noqa: E402
from test_app import make_engagement  # noqa: E402

SIZES = ((1366, 768), (390, 844))


@pytest.fixture(scope="module")
def site():
    """RunBook on a local port, with an engagement of 30 hosts and 240 findings."""
    with TestClient(app) as client:
        eid = make_engagement(client, name="In the browser", scope="192.0.2.0/24", kind="infra")
        with session_scope() as session:
            job = Job(engagement_id=eid, module="nmap", target="192.0.2.0/24", status="finished", parse_status="ok")
            session.add(job)
            session.commit()
            for n in range(1, 31):
                session.add(Service(engagement_id=eid, job_id=job.id, host=f"192.0.2.{n}", port=22, name="ssh", method="probed"))
            session.add_all([Finding(engagement_id=eid, job_id=job.id, module="nuclei", target=f"192.0.2.{n % 30 + 1}:22",
                                     title=f"Issue {n}", severity="low", detail="x" * 400) for n in range(240)])
            session.commit()
            job_id = job.id
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", lifespan="off"))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        while not server.started:
            time.sleep(0.05)
        yield f"http://127.0.0.1:{port}", eid, job_id
        server.should_exit = True
        thread.join(5)


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as p:
        chrome = shutil.which("google-chrome") or shutil.which("chromium")
        try:
            b = p.chromium.launch(args=["--no-sandbox"], **({"executable_path": chrome} if chrome else {}))
        except Exception as exc:
            pytest.skip(f"No Chromium: {exc}")
        yield b
        b.close()


@pytest.mark.parametrize("width,height", SIZES)
def test_pages_fit_and_have_no_script_errors(site, browser, width, height):
    base, eid, job = site
    page = browser.new_page(viewport={"width": width, "height": height})
    errors = []
    page.on("pageerror", lambda e: errors.append(f"{page.url}: {e}"))
    page.on("console", lambda m: errors.append(f"{page.url}: {m.text}") if m.type == "error" else None)
    for path in ("/", "/engagements/new", "/settings", "/backups", f"/jobs/{job}",
                 *(f"/engagements/{eid}{tab}" for tab in ("", "/jobs", "/services", "/map", "/findings", "/screenshots", "/activity", "/edit"))):
        page.goto(base + path)
        page.wait_for_timeout(200)
        extra = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
        assert extra <= 1, f"{path} is {extra}px too wide at {width}px"
    assert not errors, errors
    page.close()


def test_triage_from_the_keyboard_is_a_small_request(site, browser):
    base, eid, _ = site
    page = browser.new_page()
    page.goto(f"{base}/engagements/{eid}/findings")
    received = []
    page.on("response", lambda r: received.append((r.url, len(r.body()))) if "findings" in r.url else None)
    for key in ("j", "j", "2", "c"):
        page.keyboard.press(key)
        page.wait_for_timeout(300)
    row = page.locator("tr.current")
    assert (row.locator("select.severity").input_value(), row.locator("select.triage").input_value()) == ("high", "confirmed")
    assert row.locator("select.retest").is_visible() and page.locator("[data-chip=high]").inner_text() == "High 1"
    assert received and sum(size for _, size in received) < 20_000, received     # two changes
    page.close()
