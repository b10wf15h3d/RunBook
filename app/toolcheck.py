"""Tool check: installed tools, versions, flag compatibility, environment, and the self-test.

The flag check runs each tool's help command and looks for every flag RunBook's module passes
to it. A missing flag usually means the option was renamed or removed in the installed version,
so the module's command would fail or behave differently.

Missing tools can be installed from the page. Kali packages use apt-get. RunBook runs as a normal
user, so that needs the sudo rule setup.sh offers to add: it allows only "apt-get update" and
"apt-get install -y <package>" for RunBook's packages. Without the rule, the page shows the
command to run in a terminal instead. Python tools that aren't packaged for Kali (shcheck) are
installed with "pipx install", which runs as the user and needs no sudo.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from app.config import settings
from app.db import log_activity, session_scope
from app.jobs import strip_ansi
from app.registry import all_modules
from modules.base import Module
from modules.nmap import CAPABILITIES, clear_raw_cache, clear_sudo_cache, nmap_path, raw_sockets_available

CACHE_SECONDS = 600
SECLISTS = "seclists"
CHROMIUM = "chromium"
# Not a package: giving nmap raw socket capabilities, offered on the page like an install.
NMAP_CAPS = "nmap-capabilities"
MAX_INSTALL_LINES = 3000
_VERSION_RE = re.compile(r"v?\d+\.\d+")

_cache_lock = threading.Lock()
_cache: dict = {"at": 0.0, "tools": None}


@dataclass
class ToolStatus:
    module: Module
    path: str | None
    version: str = ""
    missing_flags: list[str] = field(default_factory=list)
    deprecated_flags: list[str] = field(default_factory=list)   # still accepted, but its help says they're on the way out
    help_error: str = ""

    @property
    def installed(self) -> bool:
        return self.path is not None


@dataclass
class Program:
    """One program and every module that uses it: Nmap alone runs many of them."""
    tools: list[ToolStatus]

    @property
    def binary(self) -> str:
        return self.tools[0].module.binary

    @property
    def path(self) -> str | None:
        return self.tools[0].path

    @property
    def version(self) -> str:
        return next((t.version for t in self.tools if t.version), "")

    @property
    def flags(self) -> int:
        return len({f for t in self.tools for f in t.module.expected_flags})

    @property
    def missing_flags(self) -> list[ToolStatus]:
        return [t for t in self.tools if t.missing_flags]

    @property
    def missing_by(self) -> list[tuple[list[str], list[ToolStatus]]]:
        """The options that are missing, each set of them once, with the tools that use it."""
        groups: dict[tuple[str, ...], list[ToolStatus]] = {}
        for t in self.missing_flags:
            groups.setdefault(tuple(t.missing_flags), []).append(t)
        return [(list(flags), tools) for flags, tools in groups.items()]

    @property
    def help_error(self) -> str:
        return next((t.help_error for t in self.tools if t.help_error), "")

    @property
    def deprecated_flags(self) -> list[str]:
        return sorted({f for t in self.tools for f in t.deprecated_flags})

    @property
    def package(self) -> str:
        return next((package_of(t.module) for t in self.tools if package_of(t.module)), "")

    @property
    def state(self) -> str:
        """fail: not installed, or an option is missing. warn: couldn't check, or an option is deprecated. ok: ready."""
        return "fail" if not self.path or self.missing_flags else "warn" if self.help_error or self.deprecated_flags else "ok"


def programs(tools: list[ToolStatus]) -> list[Program]:
    """The tools grouped by program, with those that need attention first."""
    groups: dict[str, list[ToolStatus]] = {}
    for t in tools:
        groups.setdefault(t.module.binary, []).append(t)
    order = {"fail": 0, "warn": 1, "ok": 2}
    return sorted((Program(g) for g in groups.values()), key=lambda p: order[p.state])


def _run(cmd: list[str], timeout: int = 20) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                             stdin=subprocess.DEVNULL, errors="replace")
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return strip_ansi((out.stdout or "") + "\n" + (out.stderr or ""))


def _version_line(text: str, prefer: str = "") -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if prefer:
        preferred = [l for l in lines if prefer.lower() in l.lower()]
        lines = preferred or lines
    line = next((l for l in lines if _VERSION_RE.search(l)), lines[0] if lines else "")
    return line[:160]


def flag_present(flag: str, help_text: str) -> bool:
    """True if the flag appears as a whole option in help text (so -recursion doesn't match -recursion-depth),
    or in a shorthand list: Nmap's help writes -sS, -sT and -sA as "-sS/sT/sA"."""
    if re.search(r"(?<![\w-])" + re.escape(flag) + r"(?![\w-])", help_text):
        return True
    dashes, name = re.match(r"(-*)(.*)", flag).groups()
    return any(dashes == group[1] and name in group[2].split("/")
               for group in re.finditer(r"(?<![\w/-])(-{1,2})(\w[\w-]*(?:/\w[\w-]*)+)", help_text))


def flag_deprecated(flag: str, help_text: str) -> bool:
    """Does the option's own entry in the help text say it's deprecated? Many tools ignore such an option rather
    than refuse it, so the job would run without it."""
    entry = re.search(r"^[ \t]*(?:-\w[^\n]*?, )?" + re.escape(flag) + r"(?![\w-])[^\n]*(?:\n[ \t]+[^\s-][^\n]*)*", help_text, re.M)
    if not entry:
        return False
    # "[DEPRECATED]", "(deprecated)", "DEPRECATED:", "is deprecated" and "deprecated, use -x" are about the option.
    # shcheck's -k "Display deprecated headers" isn't.
    said = r"[\[(]\s*deprecated\b|\bdeprecated\s*(?:[:;,.)\]]|$|in favou?r|since|use\b|and\b|option|flag)|\b(?:is|are|now|been)\s+deprecated\b"
    return re.search(said, entry[0], re.I | re.M) is not None


def check_tool(module: Module) -> ToolStatus:
    path = module.resolved_path()
    status = ToolStatus(module, path)
    if not path:
        return status
    cmd = module.version_command()
    text = _run(cmd) if cmd else ""
    if module.version_pattern:
        text = "\n".join(l for l in text.splitlines() if re.search(module.version_pattern, l))
    status.version = _version_line(text, module.pipx_package) if cmd else ""
    help_cmd = module.help_command()
    if help_cmd and module.expected_flags:
        text = _run(help_cmd)
        if not text.strip():
            status.help_error = "no help output"
        else:
            status.missing_flags = [f for f in module.expected_flags if not flag_present(f, text)]
            status.deprecated_flags = [f for f in module.expected_flags if flag_deprecated(f, text)]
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


def clear_cache() -> None:
    with _cache_lock:
        _cache["tools"] = None


@dataclass
class EnvCheck:
    label: str
    state: str      # ok, warn, fail
    detail: str
    install: str = ""   # package that fixes this, offered as an Install button


def environment_checks() -> list[EnvCheck]:
    checks: list[EnvCheck] = []
    results = settings.results_dir
    results.mkdir(parents=True, exist_ok=True)
    writable = os.access(results, os.W_OK)
    checks.append(EnvCheck("Results folder", "ok" if writable else "fail",
                           f"{results} is {'writable' if writable else 'not writable'}"))
    checks.append(EnvCheck("Database", "ok", str(settings.database)))

    needs_pipx = [m.name for m in all_modules() if m.pipx_package and not m.installed()]
    if needs_pipx and not shutil.which("pipx"):
        checks.append(EnvCheck("pipx", "warn", f"not installed. It's needed to install {', '.join(needs_pipx)}.",
                               install="pipx"))
    if not Path("/usr/share/seclists").is_dir():
        checks.append(EnvCheck("SecLists", "warn", "not installed. Feroxbuster and ffuf use its wordlists.",
                               install=SECLISTS))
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

    from modules.httpx import chrome_path
    chrome = chrome_path()
    checks.append(EnvCheck("Chromium", "ok" if chrome else "warn",
                           f"installed: {chrome}" if chrome else "not installed. httpx screenshots and Katana's "
                           "headless mode need it.", install="" if chrome else CHROMIUM))

    if shutil.which("nmap"):
        clear_raw_cache()
        clear_sudo_cache()
        from modules.nmap import sudo_nmap_available
        if os.geteuid() == 0:
            checks.append(EnvCheck("Nmap SYN and UDP scans", "ok", "available (running as root)"))
        elif raw_sockets_available():
            checks.append(EnvCheck("Nmap SYN and UDP scans", "ok",
                                   f"available: tested with {nmap_path()}"))
        elif sudo_nmap_available():
            checks.append(EnvCheck("Nmap SYN and UDP scans", "ok",
                                   f"available via sudo (capabilities not set on {nmap_path()}). "
                                   "Set capabilities for slightly faster startup.",
                                   install=NMAP_CAPS))
        else:
            checks.append(EnvCheck(
                "Nmap SYN and UDP scans", "warn",
                f"not available: {nmap_path()} has no raw socket capabilities and sudo nmap isn't allowed. "
                "TCP connect scans (-sT) still work. Run bash setup.sh --nmap-caps to set capabilities.",
                install=NMAP_CAPS))
    return checks


# --- installing missing tools ---------------------------------------------------

def installable_packages() -> dict[str, tuple[str, str]]:
    """Packages the Install button may install, as {package: (method, label)}. method is apt or pipx.
    Nothing else is ever installed."""
    packages: dict[str, tuple[str, str]] = {}
    for m in all_modules():
        # Several modules can share a tool (Nmap and SMTP both use nmap): the first one names it.
        if m.apt_package:
            packages.setdefault(m.apt_package, ("apt", m.name))
        elif m.pipx_package:
            packages.setdefault(m.pipx_package, ("pipx", m.name))
    packages[SECLISTS] = ("apt", "SecLists wordlists")
    packages[CHROMIUM] = ("apt", "Chromium (headless browser)")
    if shutil.which("nmap"):
        packages[NMAP_CAPS] = ("setcap", "Nmap raw socket capabilities")
    packages["pipx"] = ("apt", "pipx")
    return packages


def package_of(module: Module) -> str:
    return module.apt_package or module.pipx_package


def apt_get() -> str:
    return shutil.which("apt-get") or "/usr/bin/apt-get"


def pipx_injects(package: str) -> tuple[str, ...]:
    """Extra packages a pipx-installed tool needs in its environment (see Module.pipx_inject)."""
    for m in all_modules():
        if m.pipx_package == package and m.pipx_inject:
            return m.pipx_inject
    return ()


def install_commands(package: str) -> list[list[str]]:
    """The commands an install runs. apt uses sudo unless RunBook is running as root; pipx never does."""
    method = installable_packages()[package][0]
    if method == "pipx":
        pipx = shutil.which("pipx") or "pipx"
        commands = [[pipx, "install", package]]
        if pipx_injects(package):
            commands.append([pipx, "inject", package, *pipx_injects(package)])
        return commands
    prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
    if method == "setcap":
        return [prefix + setcap_command()]
    return [prefix + [apt_get(), "update"], prefix + [apt_get(), "install", "-y", package]]


def setcap_command() -> list[str]:
    """The one command that gives nmap its capabilities. The sudo rule allows exactly this."""
    # The same path setup.sh writes into the sudo rule, or sudo won't match it.
    setcap = "/usr/sbin/setcap" if os.path.exists("/usr/sbin/setcap") else (shutil.which("setcap") or "/usr/sbin/setcap")
    return [setcap, CAPABILITIES, nmap_path()]


def manual_command(package: str) -> str:
    method = installable_packages().get(package, ("apt",))[0]
    if method == "pipx":
        inject = pipx_injects(package)
        return f"pipx install {package}" + (f" && pipx inject {package} {' '.join(inject)}" if inject else "")
    if method == "setcap":
        return f"sudo setcap {CAPABILITIES} {nmap_path()}"
    return f"sudo apt update && sudo apt install -y {package}"


def can_install(package: str) -> bool:
    """True if RunBook can run the install without a password."""
    method = installable_packages().get(package, ("apt",))[0]
    if method == "pipx":
        return shutil.which("pipx") is not None
    command = setcap_command() if method == "setcap" else [apt_get(), "install", "-y", package]
    if os.geteuid() == 0:
        return shutil.which(command[0]) is not None
    if not shutil.which("sudo"):
        return False
    try:
        result = subprocess.run(["sudo", "-n", "-l"] + command,
                                capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


class Installer:
    """Runs one install at a time in the background and keeps its output for the page."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.package = ""
        self.status = "idle"        # idle, running, done, failed
        self.lines: list[str] = []
        self.started: datetime | None = None
        self.finished: datetime | None = None
        self.log_path: Path | None = None

    @property
    def running(self) -> bool:
        return self.status == "running"

    def tail(self, index: int) -> tuple[list[str], str]:
        """Output lines from absolute index `index`, and the current status. Lets the Tool check page
        stream an install's output live (like a job's), instead of reloading the whole page."""
        with self._lock:
            return self.lines[index:], self.status

    def start(self, package: str) -> None:
        if package not in installable_packages():
            raise ValueError(f"{package} isn't a package RunBook installs")
        with self._lock:
            if self.status == "running":
                raise ValueError(f"{self.package} is still being installed. Wait for it to finish.")
            if not can_install(package):
                if installable_packages()[package][0] == "pipx":
                    raise ValueError("pipx isn't installed. Install pipx first, then try again.")
                if installable_packages()[package][0] == "setcap":
                    raise ValueError("RunBook isn't allowed to set nmap's capabilities. Run bash setup.sh --sudo-rule "
                                     f"to allow it, or run this in a terminal: {manual_command(package)}")
                raise ValueError(f"RunBook isn't allowed to install packages. Run this in a terminal instead: "
                                 f"{manual_command(package)}")
            self.package, self.status, self.lines = package, "running", []
            self.started, self.finished = datetime.now(), None
            folder = settings.logs_dir / "installs"
            folder.mkdir(parents=True, exist_ok=True)
            self.log_path = folder / f"{self.started:%Y-%m-%d_%H%M%S}_{package}.log"
        threading.Thread(target=self._run, args=(package,), name="runbook-install", daemon=True).start()

    def _add(self, line: str, log) -> None:
        line = strip_ansi(line.rstrip())
        if not line.strip():
            return
        with self._lock:
            self.lines.append(line)
            if len(self.lines) > MAX_INSTALL_LINES:
                del self.lines[: len(self.lines) - MAX_INSTALL_LINES]
        log.write(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {line}\n")
        log.flush()

    def _run(self, package: str) -> None:
        ok = False
        try:
            ok = self._install(package)
        except Exception as exc:  # never leave the installer stuck in "running"
            with self._lock:
                self.lines.append(f"Install failed unexpectedly: {exc}")
        finally:
            with self._lock:
                self.status = "done" if ok else "failed"
                self.finished = datetime.now()
            clear_cache()
            clear_raw_cache()
            clear_sudo_cache()
            with session_scope() as session:
                if package == NMAP_CAPS:
                    log_activity(session, None, "nmap capabilities set" if ok else "setting nmap capabilities failed",
                                 f"{' '.join(setcap_command())}. Log: {self.log_path}")
                else:
                    log_activity(session, None, "tool installed" if ok else "tool install failed",
                                 f"{package}. Log: {self.log_path}")

    def _install(self, package: str) -> bool:
        ok = True
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        with self.log_path.open("w", encoding="utf-8") as log:
            for cmd in install_commands(package):
                self._add("$ " + " ".join(cmd), log)
                try:
                    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                            errors="replace", stdin=subprocess.DEVNULL, env=env)
                except OSError as exc:
                    self._add(f"Could not start: {exc}", log)
                    ok = False
                    break
                for line in proc.stdout:
                    self._add(line, log)
                if proc.wait() != 0:
                    self._add(f"Exited with code {proc.returncode}", log)
                    ok = False
                    break
        return ok


installer = Installer()
