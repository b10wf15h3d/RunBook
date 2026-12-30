"""The contract every tool module follows.

A module is one Python file in this folder that defines `module = SomeModule()`.
RunBook discovers it automatically and gives it its own panel on the engagement page.

The same build_command() function produces both the preview shown in the panel and the
command that actually runs, so what you review is exactly what runs. Commands are always
argument lists and are never passed through a shell.

Jobs run with the job's evidence folder as the working directory, so output files are
written with relative names (e.g. "nmap.xml") and the preview matches the real command.
"""
from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit


class ParseError(Exception):
    """Raised by a parser that cannot read the tool's output. The job is shown as 'parse failed'."""


# Shared ANSI escape sequence handling, used by modules that parse coloured terminal output.
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from coloured terminal output."""
    return ANSI_RE.sub("", text)


@dataclass
class Choice:
    value: str
    label: str


@dataclass
class Option:
    name: str
    label: str
    choices: list[Choice]
    default: str
    help: str = ""
    empty_message: str = ""                  # shown when there are no choices (e.g. no wordlists found)


@dataclass
class Context:
    proxy: str = ""          # engagement upstream proxy, e.g. http://127.0.0.1:8080
    # For host modules: in-scope web services already discovered on the target (e.g. by Nmap)
    web_services: list[str] = field(default_factory=list)
    # For a host:port service target: the service Nmap identified there, and whether it uses TLS
    service_name: str = ""
    service_tls: bool = False
    # For CMS modules (see Module.cms): the CMSs WhatWeb or httpx detected on the target, lower case
    detected_cms: list[str] = field(default_factory=list)
    # For a sweep module's "all services" target: every service in the sweep, as host:port
    sweep_targets: list[str] = field(default_factory=list)
    # For modules with wants_crawl: the katana.jsonl of the latest finished Katana job that covers the
    # target, and that job's id. Empty when there isn't one.
    crawl_file: str = ""
    crawl_job: int | None = None
    # Is another URL or target allowed right now (in scope, within the engagement dates)? For modules
    # whose command touches more than its target; list those in command_targets() so they're checked
    # again when the job starts.
    allowed: Callable[[str], bool] = lambda target: False
    # With an authentication profile: paths the job must never request (e.g. /logout). Modules with
    # excludes_paths honour them, in exclude_args() or in build_command() (ctx.exclude_paths).
    exclude_paths: list[str] = field(default_factory=list)


@dataclass
class FindingData:
    title: str
    severity: str = "info"   # critical, high, medium, low, info, unrated
    target: str = ""
    detail: str = ""
    raw_file: str = ""
    found_at: datetime | None = None   # when the tool reported it (local time), if its output says

    def as_dict(self) -> dict:
        data = {
            "title": self.title, "severity": self.severity, "target": self.target,
            "detail": self.detail, "raw_file": self.raw_file,
        }
        if self.found_at:
            data["found_at"] = self.found_at.isoformat(timespec="seconds")
        return data


def parse_timestamp(text) -> datetime | None:
    """A tool's ISO 8601 timestamp (e.g. 2026-12-17T22:50:01.123456789Z) as naive local time, or None."""
    if not isinstance(text, str):
        return None
    m = re.match(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?$", text.strip())
    if not m:
        return None
    zone = m[2] or ""
    if zone and zone != "Z" and ":" not in zone:
        zone = zone[:3] + ":" + zone[3:]
    try:
        when = datetime.fromisoformat(m[1] + ("+00:00" if zone == "Z" else zone))
    except ValueError:
        return None
    return when.astimezone().replace(tzinfo=None) if when.tzinfo else when


@dataclass
class ServiceData:
    host: str
    port: int
    protocol: str = "tcp"
    name: str = ""
    product: str = ""
    version: str = ""
    tls: bool = False
    url: str = ""
    method: str = ""     # how Nmap named the service: "probed" (identified by -sV) or "table" (from the port number)


@dataclass
class ProbeData:
    """Whether a web service answered HTTP (from httpx)."""
    url: str
    live: bool
    status: int | None = None
    title: str = ""
    server: str = ""
    tech: str = ""
    error: str = ""
    screenshot: str = ""     # path of the page's screenshot inside the job folder, if one was taken


@dataclass
class Coverage:
    """What a complete port scan looked at, so ports it no longer finds can be marked. See JobRunner._mark_gone."""
    ports: dict[str, list[tuple[int, int]]]            # protocol: (first, last) port ranges scanned
    unreachable: set[str] = field(default_factory=set)  # hosts the scan says were down

    def covers(self, protocol: str, port: int) -> bool:
        return any(first <= port <= last for first, last in self.ports.get(protocol, []))


# What Nmap writes as a script's output when the script itself crashed. It tested nothing.
CRASHED_SCRIPT = re.compile(r'<script id="([^"]*)" output="ERROR: Script execution failed \(use -d to debug\)"\s*'
                            r'(?:/>|>(?:(?!<script\b).)*?</script>)', re.S)


@dataclass
class ParseResult:
    # "ok" = output read and understood; "empty" = nothing was tested or no results, check the raw output;
    # "partial" = real results, but the tool didn't finish
    status: str
    summary: str
    findings: list[FindingData] = field(default_factory=list)
    services: list[ServiceData] = field(default_factory=list)
    probes: list[ProbeData] = field(default_factory=list)
    coverage: Coverage | None = None     # port scans only


class Module:
    id: str = ""
    name: str = ""
    description: str = ""
    binary: str = ""
    # "url" for web modules, "host" for host/network modules, "service" for modules that run against
    # one discovered service (host:port), chosen by the Nmap service names in service_names.
    target_type: str = "url"
    # Which group of panels the module belongs to: "discovery", "web" or "infra". The engagement's
    # type decides which groups are offered (see GROUPS_FOR_TYPE in app/core.py).
    group: str = "web"
    # For service modules: the Nmap service names this module handles (e.g. ("ssh",)), and a label
    # for them in messages and the "Run on all" button (e.g. "SSH"). Only services Nmap identified
    # with service detection count, never a name guessed from the port number.
    service_names: tuple[str, ...] = ()
    service_label: str = ""
    # For service modules: which services it's offered, "tcp", "udp" or both. A UDP service is only ever
    # found by Nmap UDP.
    protocols: tuple[str, ...] = ("tcp",)
    # Also offer ports Nmap only named from the port number, if they answered. Just for a tool whose own first
    # request is what identifies the service: Nmap rarely identifies IKE gateways.
    accepts_guessed: bool = False
    # For service modules: also offer any open port with one of these numbers, whatever Nmap called it.
    # For services Nmap's -sV labels generically — Elasticsearch, CouchDB and other HTTP-spoken stores
    # show up as "http" on 9200/5984 — matching by service name alone never fires, so a well-known port
    # is the reliable trigger. Usually paired with accepts_guessed, so a port named only from the table
    # (never confirmed by -sV) still qualifies.
    service_ports: tuple[int, ...] = ()
    # The tool tests one domain: its panel has a Domain option listing the hostnames in scope.
    needs_domain: bool = False
    # Engagement types the module is offered on ("web", "infra"). Empty: every type its group is offered on.
    engagement_types: tuple[str, ...] = ()
    # Which section of the Infrastructure group the module's panel goes in on infrastructure engagements
    # (see app/sections.py): "remote", "mail", "tls", "databases", "management", "voip", "printers",
    # "names", "vpn", "files", "directory" or "containers". Empty: an "Other tools" section.
    family: str = ""
    # Which section of the Web group the module's panel goes in on web engagements: "fingerprint",
    # "crawl", "headers" or "vuln". CMS scanners (cms set) go in the CMS section. Empty: "Other tools".
    web_family: str = ""
    # The tool connects to the host, not a specific port, so several matching open ports on one host
    # (e.g. SMB on 139 and 445) would run the identical command. Offer one target per host instead.
    one_target_per_host: bool = False
    # A service module that also offers one "all services" target (core.SWEEP_TARGET): one job over every
    # service it's offered, with them all in the command. Its Run on all button isn't offered.
    sweep: bool = False
    # For service modules: leave out the web services (web tools get those as URLs).
    skip_web_services: bool = False
    # For CMS scanners: the CMSs the module handles, as WhatWeb or httpx name them, lower case
    # (e.g. ("wordpress",)). The module is then only offered web targets where one was detected.
    cms: tuple[str, ...] = ()
    # Shown in the panel when no in-scope target suits the module, instead of the generic message.
    no_targets_text: str = ""
    supports_proxy: bool = False
    ok_exit_codes: tuple[int, ...] = (0,)
    order: int = 100
    # Flags build_command() relies on. The tool check page looks for each one in help_command()'s
    # output, to catch options that were renamed or removed in the installed version.
    expected_flags: tuple[str, ...] = ()
    # How the tool check page installs the tool: a Kali package (apt), or a Python package via pipx.
    apt_package: str = ""
    pipx_package: str = ""
    # Extra Python packages the pipx install needs in the tool's own environment ("pipx inject").
    pipx_inject: tuple[str, ...] = ()
    # For tools with no version flag: a regex picking the version line(s) out of version_command()'s output.
    version_pattern: str = ""
    # For tools with no output-file option: save the tool's raw terminal output, untouched, under this name.
    stdout_file: str = ""
    # Give build_command() the latest Katana crawl that covers the target (ctx.crawl_file, ctx.crawl_job).
    wants_crawl: bool = False
    # Authentication profiles (web modules): the option that adds a request header, e.g. "-H". Empty means
    # the tool can't send them, and its panel has no Authentication choice. RunBook puts auth_args() after
    # the program name, with «Profile: Header» placeholders; the real values are only filled in when the
    # tool starts, and never written to command.txt, the live output or stdout.log.
    auth_header_flag: str = ""
    # The tool takes every header in one argument, separated by "; " (WPScan's --headers).
    auth_headers_joined: bool = False
    # The tool can be told not to request some paths (an authentication profile's "never request").
    excludes_paths: bool = False

    # --- to implement ---------------------------------------------------------
    def options(self) -> list[Option]:
        return []

    def options_for(self, domains: list[str]) -> list[Option]:
        """options(), plus the Domain option for a module that needs one. domains: the hostnames in scope."""
        if not self.needs_domain:
            return self.options()
        return [Option("domain", "Domain", [Choice(d, d) for d in domains],
                       # The shortest name is the likeliest zone: example.com rather than www.example.com
                       default=min(domains, key=lambda d: d.count("."), default=""),
                       help="The domain to look up on this server, from the hostnames in scope.",
                       empty_message="No hostnames in scope. Add the domain to test (for example example.com) "
                                     "to scope as a hostname.")] + self.options()

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        raise NotImplementedError

    def parse(self, folder: Path, target: str) -> ParseResult:
        raise NotImplementedError

    def version_command(self) -> list[str] | None:
        return None

    def help_command(self) -> list[str] | None:
        return None

    def resolved_path(self) -> str | None:
        return shutil.which(self.binary)

    def accepts_target(self, target: str) -> bool:
        """Narrow the in-scope targets offered to this module (e.g. HTTPS only)."""
        return True

    def accepts_service(self, name: str, tls: bool) -> bool:
        """Should a discovered service, by its Nmap service name, be offered to this module?
        Used by service modules, and by web modules on infrastructure engagements (testssl.sh)."""
        return name.lower() in self.service_names

    def blocked(self, opts: dict[str, str]) -> list[str]:
        """Reasons the job can't run yet with these options (e.g. missing privileges). Run is disabled
        and the server refuses the job while there are any."""
        return []

    @property
    def supports_auth(self) -> bool:
        return bool(self.auth_header_flag)

    def auth_args(self, headers: list[tuple[str, str]]) -> list[str]:
        """Arguments that add these request headers: ["-H", "Cookie: …", ...] by default."""
        if not headers or not self.auth_header_flag:
            return []
        if self.auth_headers_joined:
            return [self.auth_header_flag, "; ".join(f"{n}: {v}" for n, v in headers)]
        args: list[str] = []
        for name, value in headers:
            args += [self.auth_header_flag, f"{name}: {value}"]
        return args

    def exclude_args(self, target: str, paths: list[str]) -> list[str]:
        """Arguments that stop the tool requesting these paths on the target's site. Modules that handle
        ctx.exclude_paths in build_command() instead leave this empty."""
        return []

    def command_targets(self, command: list[str]) -> list[str]:
        """Targets the command touches besides the job's own (e.g. the http:// version of an https:// site).
        Each is checked against scope and the engagement dates when the job is queued and when it starts."""
        return []

    def confirmation(self, opts: dict[str, str]) -> str:
        """A question the tester must answer yes to before a job with these options is queued, or "". For
        options that do more than look, such as trying to exploit something."""
        return ""

    def notes(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        """Notes shown under the command preview, e.g. which pages a job will cover."""
        return []

    def input_files(self, opts: dict[str, str]) -> list[str]:
        """Files the job reads (e.g. wordlists). Their SHA-256 is recorded in versions.txt."""
        return []

    def partial_reason(self, folder: Path) -> str:
        """A short note when the tool didn't finish the work (it hit its own time limit, gave up on the target or
        lost the connection), so a partial scan isn't shown as a clean result. Empty means it ran to completion."""
        return ""

    def environment(self, folder: Path) -> dict[str, str]:
        """Extra environment variables for the tool, e.g. to keep files it writes elsewhere in the job's folder."""
        return {}

    def tidy(self, folder: Path) -> None:
        """Called when the tool has ended, before parse(): remove working files that aren't evidence."""

    # --- shared helpers -------------------------------------------------------
    def installed(self) -> bool:
        return self.resolved_path() is not None

    def resolve_options(self, submitted: dict[str, str], use_defaults: bool = False,
                        allow_missing: bool = False, domains: list[str] | None = None) -> dict[str, str]:
        """Validate submitted values against the allowed choices. Missing values get defaults.
        An option with no choices at all (e.g. no wordlists installed) is an error, unless
        allow_missing is set for display purposes, when its value is left empty."""
        resolved: dict[str, str] = {}
        for opt in self.options_for(domains or []):
            allowed = {c.value for c in opt.choices}
            if not allowed:
                if allow_missing:
                    resolved[opt.name] = ""
                    continue
                raise ValueError(opt.empty_message or f"No choices available for '{opt.label}'")
            value = None if use_defaults else submitted.get(opt.name)
            if value is None or value == "":
                value = opt.default
                if value not in allowed:
                    value = opt.choices[0].value
            if value not in allowed:
                raise ValueError(f"'{value}' isn't an allowed value for '{opt.label}'")
            resolved[opt.name] = value
        return resolved

    @staticmethod
    def proxy_hostport(proxy: str) -> str:
        """http://127.0.0.1:8080 -> 127.0.0.1:8080"""
        return urlsplit(proxy).netloc if "://" in proxy else proxy

    @staticmethod
    def site_paths_regex(target: str, paths: list[str]) -> str:
        """A regex matching those paths (and beneath them) on the target's scheme, host and port."""
        parts = urlsplit(target)
        alternatives = "|".join(re.escape(p.strip("/")) for p in paths if p.strip("/"))
        return f"^{re.escape(parts.scheme + '://' + parts.netloc)}/({alternatives})(/|\\?|#|$)"

    @staticmethod
    def console(folder: Path) -> str:
        """The tool's terminal output (stdout.log), or "" if there isn't any."""
        path = folder / "stdout.log"
        return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""

    @staticmethod
    def run_seconds(folder: Path) -> int | None:
        """How long the tool ran, from versions.txt. None if it isn't recorded."""
        path = folder / "versions.txt"
        found = re.search(r"^ran for: (\d+) seconds", path.read_text(errors="replace"), re.M) if path.exists() else None
        return int(found[1]) if found else None

    @staticmethod
    def cut_off(folder: Path, name: str) -> bool:
        """Does a JSON Lines file end part way through a line, as when the tool was killed while writing?"""
        path = folder / name
        lines = path.read_text(encoding="utf-8", errors="replace").strip().splitlines() if path.exists() else []
        if not lines:
            return False
        try:
            json.loads(lines[-1])
        except json.JSONDecodeError:
            return True
        return False

    @staticmethod
    def read_text(folder: Path, name: str) -> str:
        """A tool's output file. In XML, Nmap scripts that crashed are left out, so no parser reads the
        crash message as a result. The file itself isn't changed."""
        path = folder / name
        if not path.exists():
            raise ParseError(f"{name} was not created")
        text = path.read_text(encoding="utf-8", errors="replace")
        return CRASHED_SCRIPT.sub("", text) if name.endswith(".xml") else text

    @staticmethod
    def crashed_scripts(folder: Path) -> list[str]:
        """The Nmap scripts that crashed during this job, by name."""
        names: set[str] = set()
        for path in folder.glob("*.xml"):
            names.update(CRASHED_SCRIPT.findall(path.read_text(encoding="utf-8", errors="replace")))
        return sorted(names)
