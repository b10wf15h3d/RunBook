"""Checks against the real tools, which tests/ can't make: its stand-ins never follow a redirect or fail quietly.

Everything runs against small servers on this machine, on loopback addresses. Nothing leaves it. A tool that isn't
installed is skipped, unless RUNBOOK_REAL_TOOLS=all, which is how CI runs them in a Kali container:

    .venv/bin/python -m pytest -q tests_real
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
_tmp = Path(tempfile.mkdtemp(prefix="runbook-real-"))
(_tmp / "words").mkdir()
(_tmp / "words" / "raft-medium-directories.txt").write_text("admin\nimages\nlogin\n")
(_tmp / "config.toml").write_text(f'results_dir = "{_tmp}/results"\ndatabase = "{_tmp}/rb.db"\nlogs_dir = "{_tmp}/logs"\n'
                                  f'backup_dir = "{_tmp}/backups"\nwordlist_dirs = ["{_tmp}/words"]\n')
os.environ["RUNBOOK_CONFIG"] = str(_tmp / "config.toml")

from app.registry import get_module, load_modules  # noqa: E402
from modules.base import Context, ParseError, ParseResult  # noqa: E402

load_modules()
ALL = os.environ.get("RUNBOOK_REAL_TOOLS") == "all"
SECRET = "SESSION-SECRET-42"
# Only so a run doesn't take hours: the requests a tool makes are what's looked at, not all of its findings.
QUICKER = {"nikto": {"pause": "0"}, "nuclei": {"rate": "150"}, "whatweb": {}, "nmap": {"ports": "web", "scripts": "off"}}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self):
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        status, headers, body = self.server.answer(self.path)
        data = body.encode()
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_HEAD = do_POST = do_OPTIONS = do_TRACE = do_PUT = do_DELETE = reply

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *args):        # tools drop connections all the time
        pass


@pytest.fixture
def serve():
    """serve(answer, host) -> server. answer(path) -> (status, headers, body). server.seen lists every request."""
    servers = []

    def start(answer, host="127.0.0.1", port=0):
        server = Server((host, port), Handler)
        server.answer, server.seen = answer, []
        server.url = f"http://{host}:{server.server_address[1]}"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server
    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def need(module_id):
    module = get_module(module_id)
    if not module.installed():
        (pytest.fail if ALL else pytest.skip)(f"{module.binary} isn't installed")
    return module


def run_tool(module, target, folder, login=False, seconds=90, service=""):
    """The module's own command with its default options, as the job runner would start it. Returns what RunBook makes
    of it. A tool still going after the time allowed is stopped, and counts as "stopped"."""
    options = module.resolve_options(QUICKER.get(module.id, {}))
    command = module.build_command(target, options, Context(service_name=service))
    if login and module.supports_auth:
        command = command[:1] + module.auth_args([("Cookie", f"a=1; sid={SECRET}")]) + command[1:]
    env = dict(os.environ, TERM="xterm-256color", COLUMNS="220", **module.environment(folder))
    with (folder / "stdout.log").open("wb") as out:
        try:
            subprocess.run(command, cwd=folder, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                           timeout=seconds)
        except subprocess.TimeoutExpired:
            return ParseResult("stopped", f"still running after {seconds} seconds")
    if module.stdout_file:
        (folder / module.stdout_file).write_bytes((folder / "stdout.log").read_bytes())
    (folder / "command.txt").write_text(json.dumps(command))
    try:
        result = module.parse(folder, target)
    except ParseError as exc:             # the job would say "Parse failed: check raw output"
        return ParseResult("failed", str(exc))
    if result.status in ("ok", "empty") and module.partial_reason(folder):
        result.status = "partial"
    return result
