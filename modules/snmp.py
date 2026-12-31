"""snmp-check: SNMP enumeration against one management service.

Offered the services Nmap identified as snmp (usually UDP 161). snmp-check enumerates system
information, running processes, network interfaces, routing, listening ports, installed software
and user accounts — everything an SNMP agent exposes with the configured community string.

By default it tries the community string "public". You can set a custom community string in the
options. The tool writes to stdout, so RunBook saves the raw terminal output as snmp-check.out.

Findings:
- System information (sysDescr, sysContact, sysName, sysLocation) is always reported as info.
- When the default "public" community string works, that's flagged as unrated for the tester to
  assess (it usually means the SNMP agent is misconfigured or using defaults).
- Interesting sections (user accounts, running processes, network interfaces, routing, listening
  ports, installed software, storage) are reported as info findings with their content.
"""
from __future__ import annotations

import re
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult


# Section headers snmp-check prints, with a human-readable label for each
SECTIONS = (
    ("System information", "System information"),
    ("User accounts", "User accounts"),
    ("Network information", "Network information"),
    ("Network interfaces", "Network interfaces"),
    ("Network IP", "Network addresses"),
    ("Routing information", "Routing information"),
    ("TCP connections and listening ports", "Listening ports"),
    ("Listening UDP ports", "UDP listening ports"),
    ("Network services", "Network services"),
    ("Processes", "Running processes"),
    ("Storage information", "Storage information"),
    ("File system information", "File systems"),
    ("Device information", "Devices"),
    ("Software components", "Installed software"),
    ("IOS Software", "IOS version"),
    ("Share", "Network shares"),
)
SECTION_RE = re.compile(r"^\[\*\]\s+(.+?):?$")     # "[*] System information:"
MESSAGE_RE = re.compile(r"^\[[+!x]\]")               # "[+] Try to connect…", "[!] … timeout"


class SnmpModule(Module):
    id = "snmp"
    name = "SNMP"
    description = "SNMP enumeration: system info, users, processes, interfaces, routing, software."
    binary = "snmp-check"
    apt_package = "snmpcheck"        # the command is snmp-check; Kali's package isn't spelled that way
    target_type = "service"
    group = "infra"
    service_names = ("snmp",)
    service_label = "SNMP"
    protocols = ("udp",)
    family = "management"
    order = 50
    stdout_file = "snmp-check.out"
    expected_flags = ("-c", "-v", "-p", "-t")

    def options(self) -> list[Option]:
        return [
            Option("community", "Community string", [
                Choice("public", "public (most common default)"),
                Choice("private", "private"),
            ], default="public",
               help="The SNMP community string to try"),
            Option("version", "SNMP version", [
                Choice("2c", "v2c (default, most common)"),
                Choice("1", "v1"),
            ], default="2c"),
            Option("timeout", "Timeout", [
                Choice("10", "10 seconds"),
                Choice("30", "30 seconds"),
                Choice("60", "60 seconds"),
            ], default="10"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The SNMP module needs a host:port service target")
        cmd = ["snmp-check", "-c", opts["community"], "-v", opts["version"],
               "-p", str(t.port), "-t", opts["timeout"], t.host]
        return cmd

    def version_command(self) -> list[str]:
        return ["snmp-check", "-h"]

    def help_command(self) -> list[str]:
        return ["snmp-check", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        text = self.read_text(folder, self.stdout_file)
        if not text.strip():
            return ParseResult("empty", "No results: snmp-check printed nothing. Check the raw output.")

        # Check for common failure messages
        lower = text.lower()
        if "timeout" in lower and "no response" in lower:
            return ParseResult("empty", "SNMP agent didn't respond (timeout). The service may be "
                               "unreachable or the community string may be wrong.")
        if "no response from remote host" in lower:
            return ParseResult("empty", "No response from the SNMP agent. The service may be "
                               "unreachable, firewalled, or the community string may be wrong.")

        findings: list[FindingData] = []
        sections_found: dict[str, str] = {}
        current_section = ""
        current_lines: list[str] = []

        for line in text.splitlines():
            match = SECTION_RE.match(line.strip())
            if match:
                if current_section and any(l.strip() for l in current_lines):
                    sections_found[current_section] = "\n".join(current_lines)
                current_section = match.group(1).strip()
                current_lines = []
            elif MESSAGE_RE.match(line.strip()):
                continue
            elif current_section:
                current_lines.append(line.rstrip())

        # Save last section
        if current_section and any(l.strip() for l in current_lines):
            sections_found[current_section] = "\n".join(current_lines)

        if not sections_found:
            # Could be an error or unexpected output format
            if "timeout" in lower:
                return ParseResult("empty", "The SNMP agent didn't answer: the community string may be wrong, or the "
                                   "port filtered. Nothing was read.")
            if "error" in lower:
                return ParseResult("empty", "snmp-check reported an error. Check the raw output.")
            raise ParseError("snmp-check output doesn't contain recognisable sections")

        # Check if the community string worked (we got sections back = it worked)
        # Determine what community string was used from command.txt
        command = (folder / "command.txt").read_text() if (folder / "command.txt").exists() else ""
        community = "public"
        if "-c" in command:
            parts = command.split()
            for i, part in enumerate(parts):
                if part == "-c" and i + 1 < len(parts):
                    community = parts[i + 1]
                    break

        if community.lower() in ("public", "private"):
            findings.append(FindingData(
                title=f'SNMP default community string "{community}" accepted',
                severity="unrated", target=target,
                detail=f'The SNMP agent responds to the default community string "{community}". '
                       "This often means the agent is using factory defaults and may expose "
                       "sensitive system information to anyone who can reach it.",
                raw_file=self.stdout_file))

        # System information
        if "System information" in sections_found:
            content = sections_found["System information"].strip()
            findings.append(FindingData(
                title="SNMP system information", severity="info", target=target,
                detail=content, raw_file=self.stdout_file))

        # Interesting sections as individual findings
        for header, label in SECTIONS:
            if header == "System information":
                continue  # already handled above
            if header in sections_found:
                content = sections_found[header].strip()
                if not content:
                    continue
                # Count items (non-empty lines that look like data)
                data_lines = [l for l in content.splitlines() if l.strip() and not l.strip().startswith("---")]
                count = len(data_lines)
                if count == 0:
                    continue
                findings.append(FindingData(
                    title=f"SNMP {label}: {count} item(s) enumerated",
                    severity="info", target=target,
                    detail=content if count <= 100 else "\n".join(data_lines[:100]) + f"\n... ({count - 100} more)",
                    raw_file=self.stdout_file))

        total_sections = len(sections_found)
        summary = f"SNMP enumeration: {total_sections} section(s) returned"
        if community.lower() in ("public", "private"):
            summary += f' (default community "{community}")'
        return ParseResult("ok", summary, findings)


module = SnmpModule()
