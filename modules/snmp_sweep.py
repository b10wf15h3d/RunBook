"""SNMP community sweep and v3 engine info, via Nmap.

The snmp module (snmp-check) enumerates everything one known community string exposes. This module
complements it: it sweeps community strings with Nmap's snmp-brute (the same job onesixtyone does — a
read-only guess against a built-in list, so no extra tool to install), and reads the SNMPv3 engine
information with snmp-info. It's offered the services Nmap identified as snmp (usually UDP 161) and runs
as a UDP scan, so it needs nmap's capabilities or the sudo rule like the other UDP modules.

Findings:
- Each valid community string snmp-brute finds is flagged as unrated (a working community string, often
  a default such as public/private, exposes the agent to anyone who can reach it).
- The SNMPv3 engine ID and boot counter (snmp-info) are reported as info: an SNMPv3 agent answering an
  unauthenticated engine-discovery request confirms it's reachable and discloses its engine identity.

Not captured from a real run: the parser follows snmp-brute's and snmp-info's documented NSE output;
check the first job's results against the raw snmp-sweep.txt.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args, nmap_needs_sudo, udp_blocked


class SnmpSweepModule(Module):
    id = "snmp-sweep"
    name = "SNMP community sweep"
    description = "Nmap's snmp-brute (community-string sweep) and snmp-info (SNMPv3 engine info)."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("snmp",)
    service_label = "SNMP"
    protocols = ("udp",)
    accepts_guessed = True
    family = "management"
    order = 51
    expected_flags = ("-sU", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("timing", "Timing", [
                Choice("T2", "Polite (-T2)"),
                Choice("T3", "Normal (-T3)"),
            ], default="T2"),
        ]

    def blocked(self, opts: dict[str, str]) -> list[str]:
        return udp_blocked()

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The SNMP sweep module needs a host:port service target")
        base = ["sudo", "-n", "nmap", "-sU"] if nmap_needs_sudo() else ["nmap", "-sU", "--privileged"]
        return base + ["-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                       "--script", "+snmp-brute,+snmp-info", "-oX", "snmp-sweep.xml", "-oN", "snmp-sweep.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "snmp-sweep.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"snmp-sweep.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("snmp-sweep.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("snmp-sweep.xml is incomplete (the scan did not finish)")
        try:
            port_number = parse_target(target).port
        except ScopeError:
            port_number = None
        port = next((p for p in root.iter("port") if p.get("portid") == str(port_number)), None)
        if port is None:
            return ParseResult("empty", f"Nmap didn't report port {port_number}: nothing was tested. "
                               "Check the raw output.")
        state = port.find("state")
        if state is not None and state.get("state") == "open|filtered":
            return ParseResult("empty", f"Port {port_number} is open|filtered (no response): nothing was tested.")
        if state is None or state.get("state") != "open":
            how = f"{state.get('state')} ({state.get('reason')})" if state is not None else "not open"
            return ParseResult("empty", f"Port {port_number} is {how}: nothing was tested.")

        outputs = {s.get("id"): (s.get("output") or "").strip() for s in port.findall("script")}
        findings: list[FindingData] = []
        parts: list[str] = []

        def add(title: str, severity: str, detail: str) -> None:
            findings.append(FindingData(title, severity, target, detail, "snmp-sweep.txt"))

        brute = outputs.get("snmp-brute")
        if brute:
            # Lines look like "  public - Valid credentials"; some builds print "<blank> - Valid credentials".
            found = [re.split(r"\s+-\s+", line.strip())[0] for line in brute.splitlines()
                     if "valid credentials" in line.lower()]
            found = [c for c in found if c and c.lower() != "valid"]
            if found:
                shown = ", ".join(dict.fromkeys(found))
                add(f"SNMP community string(s) accepted: {shown[:80]}", "unrated",
                    f"snmp-brute found {len(found)} working community string(s): {shown}. Anyone who can reach "
                    f"UDP {port_number} can query the agent with these.\n\nsnmp-brute:\n{brute}")
                parts.append(f"{len(found)} community string(s)")

        info = outputs.get("snmp-info")
        if info:
            engine = next((line.split(":", 1)[1].strip() for line in info.splitlines()
                           if line.strip().lower().startswith("enginiddata") or "engineiddata" in line.lower()), "")
            add("SNMPv3 engine information", "info",
                f"The SNMPv3 engine answered an unauthenticated engine-discovery request"
                f"{f' (engine ID {engine})' if engine else ''}:\n\nsnmp-info:\n{info}")
            parts.append("v3 engine info")

        if not findings:
            return ParseResult("empty", "No community strings found and no SNMPv3 engine answered. "
                               "Check the raw output.", findings)
        return ParseResult("ok", "; ".join(parts), findings)


module = SnmpSweepModule()
