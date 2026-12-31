"""Do the real tools stay in scope, and does RunBook read them truthfully when a target is dead or blocking?

An expected failure (xfail) is a fault that's known and not fixed yet, listed with verdict()."""
import re
import shutil
import socket
import subprocess
import threading
from pathlib import Path

import pytest

from app.registry import all_modules, load_modules
from app.toolcheck import check_tool
from conftest import ALL, SECRET, need, run_tool
from modules.base import Context

ROOT = Path(__file__).resolve().parent.parent
load_modules()
WEB = [m.id for m in all_modules() if m.target_type == "url" and not m.cms and m.id != "testssl"]
CMS = [m.id for m in all_modules() if m.cms]
SERVICES = [m.id for m in all_modules() if m.target_type == "service" and not m.sweep]


def reached(site, folder):
    if not site.seen:
        console = (folder / "stdout.log").read_text(errors="replace")[-1500:]
        pytest.fail(f"the tool never reached the target. Its output ends:\n{console}")


def verdict(module_id, problem, known):
    """problem: what went wrong, or "". known: {module id: (why, always)} for faults that aren't fixed yet. One that
    always happens has to happen, so the entry is taken out when it's fixed."""
    why, always = known.get(module_id, ("", False))
    if problem and why:
        pytest.xfail(f"{why}: {problem}")
    assert not problem, problem
    assert not always, "this fault is fixed: take it out of the list"


@pytest.mark.parametrize("module_id", WEB + CMS)
def test_a_redirect_to_another_host_is_not_followed(module_id, serve, tmp_path):
    module = need(module_id)
    elsewhere = serve(lambda path: (200, {}, "not in scope"), host="127.0.0.2")
    site = serve(lambda path: (302, {"Location": f"{elsewhere.url}/login"}, ""))
    run_tool(module, site.url, tmp_path, login=True)
    reached(site, tmp_path)
    problem = ""
    if elsewhere.seen:
        problem = (f"{len(elsewhere.seen)} request(s) to a host out of scope, "
                   f"{'WITH' if SECRET in str(elsewhere.seen) else 'without'} the session")
    verdict(module_id, problem, {
        "whatweb": ("follows redirects by default", True), "shcheck": ("follows redirects by default", True),
        "wafw00f": ("follows redirects by default", True), "nuclei": ("some templates follow redirects anywhere", False),
        "droopescan": ("follows redirects whatever it's told", False), "joomscan": ("follows redirects", False),
        "katana": ("requests the page it's redirected to", False), "wpscan": ("requests the page it's redirected to", False)})


@pytest.mark.parametrize("module_id", WEB)
def test_only_the_path_in_scope_is_requested(module_id, serve, tmp_path):
    module = need(module_id)
    page = '<a href="/admin/panel">a</a> <a href="/shop/cart">b</a> <script src="/static/app.js"></script>'
    site = serve(lambda path: (200, {"Content-Type": "text/html"}, page) if path.split("?")[0].rstrip("/") in ("/shop", "/shop/cart")
                 else (404, {}, "no"))
    run_tool(module, f"{site.url}/shop", tmp_path)
    reached(site, tmp_path)
    outside = sorted({path for _, path, _ in site.seen if not re.match(r"/shop([/?]|$)", path)})
    verdict(module_id, f"{len(outside)} path(s), such as {', '.join(outside[:5])}" if outside else "", {
        "feroxbuster": ("follows links to other paths", True), "nuclei": ("some templates request the site's root", False),
        "katana": ("asks for robots.txt and sitemap.xml at the site's root", False),
        "nikto": ("requests / once, and its path traversal tests climb out", False)})


def test_nuclei_only_connects_to_the_port_in_scope(serve, tmp_path):
    """The default run includes network templates, which name ports of their own. Only those are run here, for time."""
    module = need("nuclei")
    ports, hits = (21, 22, 25, 3306, 6379), []
    try:
        site = serve(lambda path: (200, {}, "ok"), port=80)
        listeners = [socket.create_server(("127.0.0.1", port)) for port in ports]
    except OSError as exc:
        (pytest.fail if ALL else pytest.skip)(f"needs ports 80 and {ports}: {exc}")

    def listen(server):
        while True:
            try:
                connection, _ = server.accept()
            except OSError:
                return
            hits.append(server.getsockname()[1])
            connection.close()
    for server in listeners:
        threading.Thread(target=listen, args=(server,), daemon=True).start()
    command = module.build_command("http://127.0.0.1/shop", module.resolve_options({"rate": "150"}), Context())
    try:
        subprocess.run(command + ["-type", "tcp"], cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True, timeout=240)
    except subprocess.TimeoutExpired:
        pass
    finally:
        for server in listeners:
            server.close()
    verdict("nuclei", f"connected to port(s) {sorted(set(hits))}" if hits else "",
            {"nuclei": ("network templates use the ports they name", False)})


@pytest.mark.parametrize("module_id", WEB + CMS)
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


@pytest.mark.parametrize("module_id", ["webcheck", "ffuf", "wafw00f"])
def test_a_site_that_only_answers_503_is_not_clean(module_id, serve, tmp_path):
    module = need(module_id)
    site = serve(lambda path: (503, {}, "Service Unavailable"))
    result = run_tool(module, site.url, tmp_path)
    verdict(module_id, f"says {result.summary!r}" if result.status == "ok" else "", {
        "ffuf": ("an error on every path looks like no path matching", False),
        "wafw00f": ("a site that is down looks like no WAF", False)})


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
