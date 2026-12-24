"""Telnet: Nmap's Telnet scripts against one remote-access service: NTLM information
disclosure and encryption support.

Offered the services Nmap identified as telnet (usually TCP 23). The scripts are prefixed
with "+" so they run on the identified port whatever its number.

Findings:
- telnet-ntlm-info extracts NTLM information (domain name, server name, DNS details) if the
  server supports NTLM authentication, which is useful for further enumeration.
- telnet-encryption checks whether the Telnet server supports encryption. Unencrypted Telnet
  transmits credentials in plaintext.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args

NTLM_INFO = "telnet-ntlm-info"
ENCRYPTION = "telnet-encryption"

CHECK_SCRIPTS = {
    "all":     [NTLM_INFO, ENCRYPTION],
    "safe":    [NTLM_INFO, ENCRYPTION],
    "minimal": [NTLM_INFO],
}


class TelnetModule(Module):
    id = "telnet"
    name = "Telnet"
    description = "Nmap's Telnet scripts: NTLM information and encryption support."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("telnet",)
    service_label = "Telnet"
    family = "remote"
    order = 44
    expected_flags = ("-sT", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "Full: NTLM info and encryption check"),
                Choice("safe", "Safe: NTLM info and encryption check"),
                Choice("minimal", "Minimal: NTLM info only"),
            ], default="safe"),
            Option("timing", "Timing", [
                Choice("T2", "Polite (-T2)"),
                Choice("T3", "Normal (-T3)"),
            ], default="T2"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The Telnet module needs a host:port service target")
        scripts = ",".join("+" + s for s in CHECK_SCRIPTS[opts["checks"]])
        return ["nmap", "-sT", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port), "--script", scripts,
                "-oX", "telnet.xml", "-oN", "telnet.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "telnet.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"telnet.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("telnet.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("telnet.xml is incomplete (the scan did not finish)")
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
            findings.append(FindingData(title, severity, target, detail, "telnet.txt"))

        # Telnet is inherently insecure — flag the service itself
        add("Telnet service exposed", "unrated",
            "Telnet transmits all data (including credentials) in plaintext. "
            "Consider whether SSH is available as a secure alternative.")
        parts.append("plaintext protocol")

        # telnet-ntlm-info
        out = outputs.get(NTLM_INFO)
        if out is not None:
            info_items = {}
            for line in out.splitlines():
                line = line.strip()
                if ":" in line:
                    key, _, value = line.partition(":")
                    info_items[key.strip()] = value.strip()

            if info_items:
                detail_lines = [f"  {k}: {v}" for k, v in info_items.items()]
                domain = info_items.get("Target_Name") or info_items.get("DNS_Domain_Name", "")
                title = f"Telnet NTLM info: {domain}" if domain else "Telnet NTLM information disclosed"
                add(title, "info",
                    "telnet-ntlm-info: the server exposes NTLM information:\n" + "\n".join(detail_lines))
                if domain:
                    parts.append(f"domain: {domain}")

        # telnet-encryption
        out = outputs.get(ENCRYPTION)
        if out is not None:
            lower = out.lower()
            if "does not support" in lower or "disabled" in lower or "not supported" in lower:
                add("Telnet: encryption not supported", "unrated",
                    f"telnet-encryption: {out}\n"
                    "The Telnet server does not support encryption. All traffic, including "
                    "credentials, is transmitted in cleartext.")
                parts.append("no encryption")
            elif "supported" in lower or "enabled" in lower:
                add("Telnet: encryption supported", "info",
                    f"telnet-encryption: {out}")
                parts.append("encryption supported")
            else:
                add("Telnet encryption check", "info", f"telnet-encryption: {out}")

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = TelnetModule()
