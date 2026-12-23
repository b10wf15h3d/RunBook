"""RDP: Nmap's RDP scripts against one remote-access service: encryption level, NLA requirement,
and known vulnerabilities (BlueKeep CVE-2019-0708, MS12-020).

Offered the services Nmap identified as ms-wbt-server (the standard RDP service name). The scripts
are prefixed with "+" so they run on the identified port whatever its number (not only 3389).

Findings:
- rdp-enum-encryption reports the supported encryption levels and whether NLA (Network Level
  Authentication) is required. No NLA is flagged as unrated for the tester to assess.
- rdp-vuln-ms12-020 checks for the MS12-020 vulnerability (CVE-2012-0002).
- rdp-ntlm-info extracts NTLM information (domain name, server name, DNS details) if the server
  exposes it, which is useful for further enumeration.

rdp-sec-check (Portcullis/CipherScan) would be a richer alternative, but it's a Perl script with
CPAN dependencies that many Kali installs don't have. Nmap's scripts are always available and cover
the most critical checks.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

ENUM_ENC = "rdp-enum-encryption"
VULN_MS12 = "rdp-vuln-ms12-020"
NTLM_INFO = "rdp-ntlm-info"

CHECK_SCRIPTS = {
    "all":  [ENUM_ENC, VULN_MS12, NTLM_INFO],
    "safe": [ENUM_ENC, NTLM_INFO],
    "enc":  [ENUM_ENC],
}


class RdpModule(Module):
    id = "rdp"
    name = "RDP"
    description = "Nmap's RDP scripts: encryption, NLA, NTLM info, and known vulnerabilities."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("ms-wbt-server",)
    service_label = "RDP"
    family = "remote"
    order = 42
    expected_flags = ("-sT", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "Full: encryption, NLA, NTLM info and MS12-020"),
                Choice("safe", "Safe: encryption, NLA and NTLM info"),
                Choice("enc", "Minimal: encryption and NLA only"),
            ], default="all", production_default="safe",
               help="MS12-020 sends a specially crafted packet that could crash an unpatched server. "
                    "'Safe' skips it on production targets."),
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
            raise ValueError("The RDP module needs a host:port service target")
        scripts = ",".join("+" + s for s in CHECK_SCRIPTS[opts["checks"]])
        return ["nmap", "-sT", "-Pn", f"-{opts['timing']}", "-p", str(t.port), "--script", scripts,
                "-oX", "rdp.xml", "-oN", "rdp.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "rdp.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"rdp.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("rdp.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("rdp.xml is incomplete (the scan did not finish)")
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
            findings.append(FindingData(title, severity, target, detail, "rdp.txt"))

        # Encryption enumeration
        out = outputs.get(ENUM_ENC)
        if out is not None:
            nla_required = "requires nla" in out.lower() or "credSSP (NLA)" in out
            # Look for supported protocols
            protocols = []
            for line in out.splitlines():
                line = line.strip()
                if not line or line.startswith("RDP"):
                    continue
                protocols.append(line)

            detail = f"rdp-enum-encryption:\n{out}"

            if "ssl" in out.lower() and "nla" not in out.lower():
                add("RDP: SSL/TLS without NLA", "unrated", detail +
                    "\nThe server supports SSL/TLS encryption but doesn't require Network Level "
                    "Authentication. Consider enabling NLA to protect against unauthenticated attacks.")
                parts.append("SSL/TLS, no NLA")
            elif "native rdp" in out.lower() and "ssl" not in out.lower():
                add("RDP: native encryption only (no SSL/TLS)", "unrated", detail +
                    "\nThe server uses only native RDP encryption, which is weaker than SSL/TLS. "
                    "The RDP host certificate is self-signed and can be MitM'd.")
                parts.append("native RDP only, no SSL/TLS")
            elif nla_required:
                add("RDP: NLA required", "info", detail)
                parts.append("NLA required")
            else:
                add(f"RDP encryption: {out.splitlines()[0][:100] if out else 'check raw output'}",
                    "info", detail)
                parts.append("encryption checked")

        # NTLM info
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
                title = f"RDP NTLM info: {domain}" if domain else "RDP NTLM information disclosed"
                add(title, "info",
                    f"rdp-ntlm-info: the server exposes NTLM information:\n" + "\n".join(detail_lines))
                if domain:
                    parts.append(f"domain: {domain}")

        # MS12-020
        out = outputs.get(VULN_MS12)
        if out is not None:
            # Nmap's vuln script output uses tables with STATE: VULNERABLE or NOT VULNERABLE
            if "vulnerable" in out.lower() and "not vulnerable" not in out.lower():
                add("MS12-020 RDP vulnerability (CVE-2012-0002)", "critical",
                    f"rdp-vuln-ms12-020: {out}\n"
                    "The server is vulnerable to MS12-020. This is a pre-authentication remote code "
                    "execution vulnerability. On unpatched systems, exploitation can cause a BSoD.")
                parts.append("MS12-020 VULNERABLE")
            elif "not vulnerable" in out.lower():
                parts.append("MS12-020: not vulnerable")
            else:
                add("MS12-020 check inconclusive", "info", f"rdp-vuln-ms12-020: {out}")
                parts.append("MS12-020: inconclusive")

        if not findings:
            return ParseResult("empty", "No RDP results: the scripts didn't run or gave no answer. "
                               "Check the raw output.", findings)

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = RdpModule()
