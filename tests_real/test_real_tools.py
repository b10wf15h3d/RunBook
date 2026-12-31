"""Do the real tools stay in scope, and does RunBook read them truthfully when a target is dead or blocking?

A check marked xfail is a fault that's known and not fixed yet. When strict is on and the fault goes away, the check
fails, so the mark is taken off."""
import re
import shutil
import socket
import subprocess
from pathlib import Path

import pytest

from app.registry import all_modules, load_modules
from app.toolcheck import check_tool
from conftest import ALL, SECRET, need, run_tool

ROOT = Path(__file__).resolve().parent.parent
load_modules()
WEB = [m.id for m in all_modules() if m.target_type == "url" and not m.cms and m.id != "testssl"]
SERVICES = [m.id for m in all_modules() if m.target_type == "service" and not m.sweep]


def known(ids, marks):
    """The modules, with xfail on those that have a fault that's known: {id: (reason, strict)}"""
    return [pytest.param(i, marks=pytest.mark.xfail(reason=marks[i][0], strict=marks[i][1], raises=AssertionError)) if i in marks else i for i in ids]


def reached(site, folder):
    """Not an assertion, so an expected failure can't hide a tool that did nothing."""
    if not site.seen:
        console = (folder / "stdout.log").read_text(errors="replace")[-1500:]
        pytest.fail(f"the tool never reached the target. Its output ends:\n{console}")


FOLLOWS = "follows a redirect to another host by default"
LEAVES_PATH = "requests paths outside the target's own"
NIKTO_ROOT = LEAVES_PATH + ": / once, and its path traversal tests"


@pytest.mark.parametrize("module_id", known(WEB, {
    "whatweb": (FOLLOWS, True), "shcheck": (FOLLOWS, True), "wafw00f": (FOLLOWS, True),
    "nuclei": ("some templates follow redirects anywhere", False)}))
def test_a_redirect_to_another_host_is_not_followed(module_id, serve, tmp_path):
    module = need(module_id)
    elsewhere = serve(lambda path: (200, {}, "not in scope"), host="127.0.0.2")
    site = serve(lambda path: (302, {"Location": f"{elsewhere.url}/login"}, ""))
    run_tool(module, site.url, tmp_path, login=True)
    reached(site, tmp_path)
    assert not elsewhere.seen, f"{len(elsewhere.seen)} request(s), with the session: {SECRET in str(elsewhere.seen)}"


@pytest.mark.parametrize("module_id", known(WEB, {
    "feroxbuster": (LEAVES_PATH, True), "nuclei": (LEAVES_PATH, False), "katana": (LEAVES_PATH + " (robots.txt)", False),
    "nikto": (NIKTO_ROOT, False)}))
def test_only_the_path_in_scope_is_requested(module_id, serve, tmp_path):
    module = need(module_id)
    page = '<a href="/admin/panel">a</a> <a href="/shop/cart">b</a> <script src="/static/app.js"></script>'
    site = serve(lambda path: (200, {"Content-Type": "text/html"}, page) if path.split("?")[0].rstrip("/") in ("/shop", "/shop/cart")
                 else (404, {}, "no"))
    run_tool(module, f"{site.url}/shop", tmp_path)
    outside = {path for _, path, _ in site.seen if not re.match(r"/shop([/?]|$)", path)}
    reached(site, tmp_path)
    assert not outside, sorted(outside)[:10]


@pytest.mark.parametrize("module_id", WEB)
def test_a_dead_target_is_never_a_full_result(module_id, tmp_path):
    module = need(module_id)
    with socket.socket() as sock:         # a port that was free a moment ago: nothing answers on it
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    result = run_tool(module, f"http://127.0.0.1:{port}", tmp_path)
    assert result.status != "ok", result.summary


@pytest.mark.parametrize("module_id", SERVICES)
def test_a_closed_service_is_never_a_full_result(module_id, tmp_path, monkeypatch):
    module = need(module_id)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    offered = module.options_for(["example.test"])
    monkeypatch.setattr(module, "options_for", lambda domains: offered, raising=False)
    why = module.blocked(module.resolve_options({}))
    if why:
        pytest.skip(why[0])
    result = run_tool(module, f"127.0.0.1:{port}", tmp_path, service=(module.service_names or ("",))[0])
    assert result.status != "ok", result.summary


@pytest.mark.parametrize("module_id", known(["webcheck", "ffuf", "wafw00f"], {
    "ffuf": ("an error on every path looks like no path matching", False),
    "wafw00f": ("a site that is down behind a proxy looks like no WAF", False)}))
def test_a_site_that_only_answers_503_is_not_clean(module_id, serve, tmp_path):
    module = need(module_id)
    site = serve(lambda path: (503, {}, "Service Unavailable"))
    result = run_tool(module, site.url, tmp_path)
    assert result.status != "ok", result.summary


def iptables(action, address):
    return subprocess.run(["iptables", action, "INPUT", "-d", address, "-p", "tcp", "-j", "DROP"], capture_output=True).returncode == 0


def test_a_host_that_blocks_nmap_is_not_a_full_result(tmp_path):
    nmap = need("nmap")
    if not shutil.which("iptables") or not iptables("-A", "127.0.0.9"):
        (pytest.fail if ALL else pytest.skip)("needs iptables and the right to use it")
    try:
        result = run_tool(nmap, "127.0.0.9", tmp_path)
    finally:
        iptables("-D", "127.0.0.9")
    assert result.status == "empty" and result.coverage is None


def test_every_option_runbook_uses_exists():
    wrong = {}
    for module in all_modules():
        if module.installed():
            status = check_tool(module)
            if status.missing_flags or status.help_error:
                wrong[module.name] = status.missing_flags or status.help_error
        elif ALL:
            wrong[module.name] = "not installed"
    assert not wrong


@pytest.mark.skipif(not ALL, reason="only Kali has every package")
def test_every_package_exists():
    packages = set(re.search(r'^PACKAGES="([^"]+)"', (ROOT / "setup.sh").read_text(), re.M)[1].split())
    packages |= {m.apt_package for m in all_modules() if m.apt_package}
    missing = [p for p in sorted(packages) if subprocess.run(["apt-cache", "show", p], capture_output=True).returncode]
    assert not missing


@pytest.mark.skipif(not ALL, reason="about how Kali packages nmap")
def test_nmap_runs_udp_scans_for_a_normal_user():
    """Kali gives nmap its capabilities. If that stops, setup.sh and the README have to say so."""
    from modules.nmap import RAW_TEST
    done = subprocess.run(["runuser", "-u", "nobody", "--", *RAW_TEST], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
