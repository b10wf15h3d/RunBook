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


def test_triage_everything_that_matches(site, browser):
    base, eid, _ = site
    page = browser.new_page()
    questions, errors = [], []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(f"{base}/engagements/{eid}/findings?sev=low")
    page.locator("input.pick").first.check()
    page.get_by_role("button", name="Select all 239 that match these filters").click()
    page.locator("#bulk-count", has_text="239").wait_for()      # (the page's CSP rules out wait_for_function)
    page.once("dialog", lambda d: (questions.append(d.message), d.dismiss()))
    page.select_option("#bulk-triage", "false_positive")
    assert "239" in questions[0] and page.locator("[data-chip=low]").inner_text() == "Low 239"
    page.once("dialog", lambda d: d.accept())
    page.select_option("#bulk-triage", "false_positive")
    page.locator("#save-status", has_text="239 set to").wait_for()
    page.goto(f"{base}/engagements/{eid}/findings?sev=low&triage=false_positive")
    assert page.locator(".findings-count").inner_text().startswith("Showing 239 of 240")
    assert not errors, errors
    page.close()


def test_keyboard_and_screen_reader_basics(site, browser):
    base, eid, _ = site
    page = browser.new_page()
    for tab in ("", "/jobs", "/services", "/map", "/findings", "/screenshots", "/activity"):
        page.goto(f"{base}/engagements/{eid}{tab}")
        assert page.locator("h1").count() == 1, tab
        assert page.locator("a.skip-link[href='#main']").count() == 1 and page.locator("main#main").count() == 1
        # No link or button inside another control (a <summary>, or an SVG marked as a picture)
        assert page.locator("summary a, summary button, summary input, [role=img] [tabindex]").count() == 0, tab
    page.goto(f"{base}/engagements/{eid}/findings")
    page.keyboard.press("Tab")
    assert page.evaluate("document.activeElement.className") == "skip-link"

    # With single-key shortcuts turned off, a stray key changes nothing; it's remembered
    page.get_by_role("button", name="Shortcuts").click()
    page.get_by_label("Single-key shortcuts").uncheck()
    page.get_by_role("button", name="Close").click()
    page.reload()
    page.locator("tr.issue").first.focus()
    for key in ("j", "?"):
        page.keyboard.press(key)
    assert page.locator("tr.current").count() == 0 and not page.locator("dialog#shortcuts[open]").count()
    page.get_by_role("button", name="Shortcuts").click()
    page.get_by_label("Single-key shortcuts").check()
    page.get_by_role("button", name="Close").click()
    page.locator("tr.issue").first.focus()
    page.keyboard.press("j")
    assert page.locator("tr.current").count() == 1
    page.close()


@pytest.mark.parametrize("width,height", SIZES)
def test_a_large_map_opens_readable(site, browser, width, height):
    base, eid, _ = site
    page = browser.new_page(viewport={"width": width, "height": height})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(f"{base}/engagements/{eid}/map")
    page.locator(".map-host").nth(29).wait_for(state="attached")
    scale = "() => { const s = document.getElementById('map-svg-el'); return s.getBoundingClientRect().width / s.viewBox.baseVal.width }"
    top = "() => document.getElementById('map-svg-el').viewBox.baseVal.y"
    assert page.evaluate(scale) > 0.95          # host addresses at full size, not shrunk to fit
    host = lambda ip: page.locator(f"g.map-host[data-host='{ip}']")
    assert host("192.0.2.1").is_visible()

    # Search opens a host wherever it is
    page.get_by_label("Find a host").fill("192.0.2.30")
    page.keyboard.press("Enter")
    page.locator("g.map-port[data-host='192.0.2.30']").wait_for()
    assert page.locator("#map-details .panel-title").inner_text() == "192.0.2.30"
    page.get_by_label("Find a host").fill("198.51.100.1")
    page.keyboard.press("Enter")
    page.locator("#map-details", has_text="No host on the map matches").wait_for()

    # Scrolling moves down the grid without zooming
    page.get_by_role("button", name="Fit").click()
    page.get_by_role("button", name="Zoom in").click()
    for _ in range(3):
        page.get_by_role("button", name="Zoom in").click()
    before, at = page.evaluate(scale), page.evaluate(top)
    page.locator("#map-svg-el").hover()
    page.mouse.wheel(0, 200)
    page.wait_for_timeout(200)
    assert page.evaluate(top) > at and abs(page.evaluate(scale) - before) < 0.01
    assert not errors, errors
    page.close()
