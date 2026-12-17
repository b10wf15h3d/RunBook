"""Tool check: installed tools, versions, flag compatibility, environment, and the self-test.

The flag check runs each tool's help command and looks for every flag RunBook's module passes
to it. A missing flag usually means the option was renamed or removed in the installed version,
so the module's command would fail or behave differently.

The self-test runs every installed module against a practice target (such as OWASP Juice Shop)
through the normal job runner, and shows whether each parser read the real tool's output.
It only accepts targets on this machine or a private lab network.
"""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

from sqlmodel import Session, col, select

from app.config import settings
from app.core import create_job, scope_entries
from app.db import log_activity
from app.jobs import strip_ansi
from app.models import Engagement, Job, ScopeEntry
from app.registry import all_modules
from app.scope import ScopeError, normalise
from modules.base import Module

SELF_TEST_NAME = "RunBook self-test"
DEFAULT_PRACTICE_TARGET = "http://127.0.0.1:3000"
CACHE_SECONDS = 600
_VERSION_RE = re.compile(r"v?\d+\.\d+")

_cache_lock = threading.Lock()
_cache: dict = {"at": 0.0, "tools": None}


@dataclass
class ToolStatus:
    module: Module
    path: str | None
    version: str = ""
    missing_flags: list[str] = field(default_factory=list)
    help_error: str = ""

    @property
    def installed(self) -> bool:
        return self.path is not None


def _run(cmd: list[str], timeout: int = 20) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                             stdin=subprocess.DEVNULL, errors="replace")
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return strip_ansi((out.stdout or "") + "\n" + (out.stderr or ""))


def _version_line(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    line = next((l for l in lines if _VERSION_RE.search(l)), lines[0] if lines else "")
    return line[:160]


def flag_present(flag: str, help_text: str) -> bool:
    """True if the flag appears as a whole option in help text (so -recursion doesn't match -recursion-depth)."""
    return re.search(r"(?<![\w-])" + re.escape(flag) + r"(?![\w-])", help_text) is not None


def check_tool(module: Module) -> ToolStatus:
    path = module.resolved_path()
    status = ToolStatus(module, path)
    if not path:
        return status
    cmd = module.version_command()
    status.version = _version_line(_run(cmd)) if cmd else ""
    help_cmd = module.help_command()
    if help_cmd and module.expected_flags:
        text = _run(help_cmd)
        if not text.strip():
            status.help_error = "no help output"
        else:
            status.missing_flags = [f for f in module.expected_flags if not flag_present(f, text)]
    return status


def check_tools(refresh: bool = False) -> tuple[list[ToolStatus], float]:
    """Check every module's tool, in parallel. Results are cached for ten minutes."""
    with _cache_lock:
        if not refresh and _cache["tools"] is not None and time.time() - _cache["at"] < CACHE_SECONDS:
            return _cache["tools"], _cache["at"]
    modules = all_modules()
    with ThreadPoolExecutor(max_workers=max(1, len(modules))) as pool:
        tools = list(pool.map(check_tool, modules))
    with _cache_lock:
        _cache["tools"], _cache["at"] = tools, time.time()
    return tools, _cache["at"]


@dataclass
class EnvCheck:
    label: str
    state: str      # ok, warn, fail
    detail: str


def environment_checks() -> list[EnvCheck]:
    checks: list[EnvCheck] = []
    results = settings.results_dir
    results.mkdir(parents=True, exist_ok=True)
    writable = os.access(results, os.W_OK)
    checks.append(EnvCheck("Results folder", "ok" if writable else "fail",
                           f"{results} is {'writable' if writable else 'not writable'}"))
    checks.append(EnvCheck("Database", "ok", str(settings.database)))

    for directory in settings.wordlist_dirs:
        path = Path(directory)
        count = len(list(path.glob("*.txt"))) if path.is_dir() else 0
        if not path.is_dir():
            checks.append(EnvCheck("Wordlist folder", "warn", f"{directory} not found"))
        else:
            checks.append(EnvCheck("Wordlist folder", "ok" if count else "warn",
                                   f"{directory}: {count} wordlist(s)"))

    if os.geteuid() == 0:
        checks.append(EnvCheck("Running as", "warn", "root. Run RunBook as a normal user."))
    else:
        checks.append(EnvCheck("Running as", "ok", "a normal user"))

    nmap = shutil.which("nmap")
    if nmap:
        caps = _run(["getcap", nmap]) if shutil.which("getcap") else ""
        syn = os.geteuid() == 0 or "cap_net_raw" in caps
        checks.append(EnvCheck("Nmap SYN scans (-sS)", "ok" if syn else "warn",
                               "available" if syn else "not available: nmap has no raw socket capability. "
                               "TCP connect scans (-sT) still work. See the README to enable -sS."))
    return checks


# --- self-test -------------------------------------------------------------------

def validate_practice_target(value: str):
    """A practice target must be a URL on this machine or a private network address."""
    try:
        target = normalise(value)
    except ScopeError as exc:
        raise ValueError(f"Invalid practice target: {exc}") from exc
    if target.kind != "url":
        raise ValueError("Enter the practice target as a URL, e.g. http://127.0.0.1:3000")
    if target.host == "localhost":
        return target
    try:
        ip = ipaddress.ip_address(target.host)
    except ValueError as exc:
        raise ValueError("Use an IP address for the practice target (e.g. 127.0.0.1 or 192.168.56.10), "
                         "so it can be confirmed to be on this machine or a private network") from exc
    if not (ip.is_loopback or ip.is_private):
        raise ValueError(f"{ip} isn't a loopback or private address. The self-test only runs against "
                         "practice targets on this machine or a private lab network.")
    return target


def self_test_engagement(session: Session) -> Engagement | None:
    return session.exec(select(Engagement).where(Engagement.name == SELF_TEST_NAME)).first()


def last_practice_target(session: Session) -> str:
    engagement = self_test_engagement(session)
    if engagement:
        for entry in scope_entries(session, engagement.id):
            if "://" in entry.value:
                return entry.value
    return DEFAULT_PRACTICE_TARGET


def start_self_test(session: Session, value: str, module_ids: list[str]) -> tuple[list[int], list[tuple[str, str]]]:
    """Queue a quick job per selected module. Returns (job ids, [(module name, reason skipped)])."""
    target = validate_practice_target(value)
    today = date.today()
    engagement = self_test_engagement(session)
    if engagement is None:
        engagement = Engagement(name=SELF_TEST_NAME, client="Practice target", start_date=today,
                                end_date=today + timedelta(days=365),
                                notes="Created by Tool check for self-tests against a practice target.")
    engagement.start_date = min(engagement.start_date, today)
    engagement.end_date = max(engagement.end_date, today + timedelta(days=30))
    session.add(engagement)
    session.commit()
    session.refresh(engagement)

    host = str(normalise(target.host))
    wanted = {host, str(target)}
    if {e.value for e in scope_entries(session, engagement.id)} != wanted:
        for entry in scope_entries(session, engagement.id):
            session.delete(entry)
        for value_ in sorted(wanted):
            session.add(ScopeEntry(engagement_id=engagement.id, value=value_, production=False))
        session.commit()
        log_activity(session, engagement.id, "scope changed", f"Self-test practice target set to {target}")

    queued: list[int] = []
    skipped: list[tuple[str, str]] = []
    for module in all_modules():
        if module.id not in module_ids:
            continue
        if not module.installed():
            skipped.append((module.name, f"{module.binary} isn't installed"))
            continue
        module_target = host if module.target_type == "host" else str(target)
        if not module.accepts_target(module_target):
            skipped.append((module.name, "needs an https:// practice target"))
            continue
        try:
            job = create_job(session, engagement, module, module_target, module.self_test_options())
        except ValueError as exc:
            skipped.append((module.name, str(exc)))
            continue
        queued.append(job.id)
    log_activity(session, engagement.id, "self-test started",
                 f"{len(queued)} module(s) queued against {target}"
                 + (f"; skipped: {', '.join(n for n, _ in skipped)}" if skipped else ""))
    return queued, skipped


def latest_self_test_jobs(session: Session) -> dict[str, Job]:
    engagement = self_test_engagement(session)
    if not engagement:
        return {}
    latest: dict[str, Job] = {}
    for job in session.exec(select(Job).where(Job.engagement_id == engagement.id).order_by(col(Job.id).desc())):
        latest.setdefault(job.module, job)
    return latest


def self_test_verdict(job: Job | None) -> tuple[str, str]:
    """(label, kind) for a module's latest self-test job. kind is ok, warn, fail, active or none."""
    if job is None:
        return "Not run", "none"
    if job.status == "queued":
        return "Queued", "active"
    if job.status == "running":
        return "Running", "active"
    if job.status == "stopped":
        return "Stopped", "warn"
    if job.parse_status == "failed" or job.status == "failed":
        return "Fail", "fail"
    if job.parse_status == "empty":
        return "Check", "warn"
    if job.parse_status == "ok":
        return "Pass", "ok"
    return job.status.capitalize(), "warn"
