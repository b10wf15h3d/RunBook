"""OWASP JoomScan: Joomla scanner. Offered only web targets where WhatWeb or httpx detected Joomla."""
from __future__ import annotations

import re
from pathlib import Path

from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
YELLOW, RED = "\x1b[33m", "\x1b[31m"     # joomscan prints a result in yellow, and "nothing found" in red
# joomscan's "nothing found" messages, used when its output has no colours.
NOTHING_FOUND = ("not found", "not detected", "not vulnerable", "not alive", "ver 404")
# Sections whose results are information, not issues.
INFO_SECTIONS = ("Detecting Joomla Version", "admin finder", "Checking robots.txt existing", "FireWall Detector",
                 "Enumeration component")
TITLES = {
    "Checking Directory Listing": "Directory listing enabled",
    "Checking apache info/status files": "Readable server info/status files",
    "Finding common backup files name": "Backup file found",
    "Finding common log files name": "Log file found",
    "Checking sensitive config.php.x file": "Readable configuration file",
    "Checking Debug Mode status": "Joomla debug mode enabled",
    "Full Path Disclosure (FPD)": "Full path disclosure",
    "Checking user registration": "User registration enabled",
}


def sections(text: str) -> list[tuple[str, list[tuple[bool, str]]]]:
    """joomscan's output as [(section, [(found, message)])]. A section starts with "[+] Name" and each
    result with "[++] ". A result is "found" when joomscan printed it in yellow, or, without colours,
    when it isn't one of joomscan's "nothing found" messages."""
    result: list[tuple[str, list[tuple[bool, str]]]] = []
    current: list | None = None
    # Under a terminal each line ends \r\n, and joomscan's own \r\n inside a result becomes \r\r\n.
    for raw in re.sub(r"\r+\n", "\n", text).replace("\r", "\n").split("\n"):
        plain = ANSI.sub("", raw).rstrip()
        stripped = plain.strip()
        if stripped.startswith("[+] ") or stripped == "[+]":
            result.append((stripped[4:].strip(), []))
            current = None
            continue
        if stripped.startswith("[++]"):
            if not result:
                result.append(("", []))
            message = stripped[4:].strip()
            before = raw.split("[++]", 1)[0]
            if YELLOW in before or RED in before:
                found = before.rfind(YELLOW) > before.rfind(RED)
            else:
                found = not any(m in message.lower() for m in NOTHING_FOUND)
            current = [found, message]
            result[-1][1].append(current)
            continue
        if current is not None and result:
            current[1] += "\n" + plain
    return [(name, [(bool(f), m.strip()) for f, m in items]) for name, items in result]


class JoomscanModule(Module):
    id = "joomscan"
    name = "JoomScan"
    description = "OWASP JoomScan: Joomla version, known core and component vulnerabilities, misconfigurations."
    binary = "joomscan"
    target_type = "url"
    cms = ("joomla",)
    supports_proxy = True
    order = 52
    apt_package = "joomscan"
    stdout_file = "joomscan.out"     # joomscan's own reports go to its install folder, so keep the output instead
    expected_flags = ("--url", "--enumerate-components", "--random-agent", "--proxy")
    version_pattern = r"Version"
    no_targets_text = ("Run WhatWeb or httpx on your web targets first. JoomScan is offered the in-scope web targets "
                       "where either of them detected Joomla.")

    def help_command(self) -> list[str]:
        return ["joomscan", "--help"]

    def version_command(self) -> list[str]:
        return ["joomscan", "--version"]

    def options(self) -> list[Option]:
        return [
            Option("components", "Enumerate components", [
                Choice("off", "Off"),
                Choice("on", "On (-ec): requests each known component, many requests"),
            ], default="off"),
            Option("agent", "User agent", [
                Choice("default", "joomscan's default"),
                Choice("random", "Random (-r)"),
            ], default="default"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        # Not --no-report: Kali's 0.0.7 doesn't have it. Its report goes in joomscan's install folder, which a normal
        # user can't write to, and says nothing that isn't in its output.
        cmd = ["joomscan", "--url", target]
        if opts["components"] == "on":
            cmd.append("--enumerate-components")
        if opts["agent"] == "random":
            cmd.append("--random-agent")
        if ctx.proxy:
            cmd.append(f"--proxy={ctx.proxy}")
        return cmd

    def parse(self, folder: Path, target: str) -> ParseResult:
        path = folder / self.stdout_file
        if not path.exists():
            raise ParseError(f"{self.stdout_file} was not created")
        # Read the bytes as they are: text mode would turn joomscan's \r\r\n into a blank line.
        parsed = sections(path.read_bytes().decode("utf-8", errors="replace"))
        if not parsed:
            raise ParseError("joomscan.out has no joomscan results")
        messages = [m for _, items in parsed for _, m in items]
        if any("The target is not alive" in m for m in messages):
            return ParseResult("empty", "joomscan couldn't reach the target. Check the raw output.")

        findings: list[FindingData] = []
        version = ""
        core_vulns = component_vulns = 0
        for name, items in parsed:
            for found, message in items:
                if not found:
                    continue
                first = message.splitlines()[0].strip().rstrip(":").strip() if message else name
                if name == "Detecting Joomla Version":
                    version = first
                    findings.append(FindingData(title=first, severity="info", target=target,
                                                detail=f"Detected by joomscan.\n{message}", raw_file=self.stdout_file))
                elif name == "Core Joomla Vulnerability":
                    # One entry per known vulnerability, separated by blank lines, matched on the version only.
                    for entry in re.split(r"\n\s*\n", message):
                        lines = [line.strip() for line in entry.strip().splitlines() if line.strip()]
                        if not lines:
                            continue
                        core_vulns += 1
                        findings.append(FindingData(
                            title=lines[0][:240], severity="unrated", target=target,
                            detail="\n".join(lines[1:] + [f"Matched on the version alone ({version or 'unknown'}) by "
                                                          "joomscan's vulnerability list, which was last updated in "
                                                          "2018. Confirm it manually."]),
                            raw_file=self.stdout_file))
                elif name.startswith("Enumeration component"):
                    component = name.split("(", 1)[1].rstrip(")") if "(" in name else first
                    vulnerable = "[!] We found vulnerable component" in message
                    unsure = "we cannot ensure that it's vulnerable" in message
                    if vulnerable:
                        component_vulns += 1
                    title_match = re.search(r"^Title : (.+)$", message, re.M)
                    title = (f"Vulnerable component {component}: {title_match[1]}" if vulnerable and title_match else
                             f"Vulnerable component: {component}" if vulnerable else
                             f"Component {component} (may be vulnerable: check its version)" if unsure else
                             f"Component: {component}")
                    findings.append(FindingData(title=title[:240], severity="unrated" if vulnerable or unsure else "info",
                                                target=target, detail=message, raw_file=self.stdout_file))
                elif name.startswith(INFO_SECTIONS):
                    findings.append(FindingData(title=first[:240], severity="info", target=target, detail=message,
                                                raw_file=self.stdout_file))
                else:
                    title = TITLES.get(name) or first or name
                    findings.append(FindingData(title=title[:240], severity="unrated", target=target,
                                                detail=f"joomscan check: {name}\n{message}", raw_file=self.stdout_file))

        issues = sum(1 for f in findings if f.severity != "info")
        summary = (f"{version or 'Joomla version not identified'}, {core_vulns} known core vulnerability(ies), "
                   f"{component_vulns} vulnerable component(s), {issues} issue(s) to review")
        return ParseResult("ok", summary, findings)


module = JoomscanModule()
