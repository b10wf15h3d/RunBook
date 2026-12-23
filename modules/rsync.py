"""Rsync: Nmap's rsync scripts against one file-sharing service: module listing.

Offered the services Nmap identified as rsync (usually TCP 873). The scripts are prefixed
with "+" so they run on the identified port whatever its number.

Findings:
- rsync-list-modules lists the rsync modules (shared directories) available on the server.
  Modules accessible without authentication are flagged as unrated (the tester should assess
  whether the exposed content is sensitive).
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

RSYNC_LIST = "rsync-list-modules"

CHECK_SCRIPTS = {
    "all":     [RSYNC_LIST],
    "safe":    [RSYNC_LIST],
    "minimal": [RSYNC_LIST],
}


class RsyncModule(Module):
    id = "rsync"
    name = "Rsync"
    description = "Nmap's rsync scripts: list available modules (shared directories)."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("rsync",)
    service_label = "Rsync"
    family = "files"
    order = 58
    expected_flags = ("-sT", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "Full: list modules"),
                Choice("safe", "Safe: list modules (read-only, safe for production)"),
                Choice("minimal", "Minimal: list modules"),
            ], default="all", production_default="safe",
               help="The rsync-list-modules script is read-only and safe for production."),
            Option("timing", "Timing", [
                Choice("T2", "Polite (-T2)"),
                Choice("T3", "Normal (-T3)"),
            ], default="T3", production_default="T2"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The Rsync module needs a host:port service target")
        scripts = ",".join("+" + s for s in CHECK_SCRIPTS[opts["checks"]])
        return ["nmap", "-sT", "-Pn", f"-{opts['timing']}", "-p", str(t.port), "--script", scripts,
                "-oX", "rsync.xml", "-oN", "rsync.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "rsync.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"rsync.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("rsync.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("rsync.xml is incomplete (the scan did not finish)")
        try:
            port_number = parse_target(target).port
        except ScopeError:
            port_number = None
        port = next((p for p in root.iter("port") if p.get("portid") == str(port_number)), None)
        if port is None:
            return ParseResult("empty", f"Nmap didn't report port {port_number}: nothing was tested. "
                               "Check the raw output.")
        state = port.find("state")
        if state is None or state.get("state") != "open":
            how = f"{state.get('state')} ({state.get('reason')})" if state is not None else "not open"
            return ParseResult("empty", f"Port {port_number} is {how}: nothing was tested.")

        outputs = {s.get("id"): (s.get("output") or "").strip() for s in port.findall("script")}
        findings: list[FindingData] = []
        parts: list[str] = []

        def add(title: str, severity: str, detail: str) -> None:
            findings.append(FindingData(title, severity, target, detail, "rsync.txt"))

        # rsync-list-modules
        out = outputs.get(RSYNC_LIST)
        if out is not None:
            # Parse module names and descriptions
            modules_found: list[tuple[str, str]] = []
            for line in out.splitlines():
                line = line.strip()
                if not line:
                    continue
                # Format: "module_name    description text"
                parts_line = line.split(None, 1)
                if parts_line:
                    name = parts_line[0]
                    desc = parts_line[1] if len(parts_line) > 1 else ""
                    if name and not name.startswith("@"):
                        modules_found.append((name, desc))

            if modules_found:
                detail_lines = [f"  {name}" + (f" — {desc}" if desc else "")
                               for name, desc in modules_found]
                n = len(modules_found)
                add(f"Rsync: {n} module{'s' if n != 1 else ''} listed (anonymous access)",
                    "unrated",
                    f"The rsync server lists {n} module(s) accessible without authentication:\n"
                    + "\n".join(detail_lines) +
                    "\n\nAnonymously listed modules may contain sensitive data. "
                    "Check whether authentication is required to read their contents.")
                parts.append(f"{n} module{'s' if n != 1 else ''} listed")
            else:
                add("Rsync: no modules listed", "info",
                    f"rsync-list-modules:\n{out}\n"
                    "The server responded but listed no modules.")
                parts.append("no modules")

        if not findings:
            return ParseResult("empty", "No Rsync results: the scripts didn't run or gave no answer. "
                               "Check the raw output.", findings)

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = RsyncModule()
