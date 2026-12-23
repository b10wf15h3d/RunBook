"""IPMI: Nmap's IPMI scripts against one management service: version detection and
cipher-zero authentication bypass.

Offered the services Nmap identified as ipmi or asf-rmcp (usually UDP 623). The scripts are
prefixed with "+" so they run on the identified port whatever its number.

Findings:
- ipmi-version detects the IPMI protocol version and reports whether the BMC is accessible.
- ipmi-cipher-zero checks for the IPMI 2.0 cipher-zero vulnerability, which allows
  authentication bypass (the BMC accepts connections with no credentials when cipher suite 0
  is enabled).
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

IPMI_VERSION = "ipmi-version"
IPMI_CIPHER_ZERO = "ipmi-cipher-zero"

CHECK_SCRIPTS = {
    "all":     [IPMI_VERSION, IPMI_CIPHER_ZERO],
    "safe":    [IPMI_VERSION, IPMI_CIPHER_ZERO],
    "minimal": [IPMI_VERSION],
}


class IpmiModule(Module):
    id = "ipmi"
    name = "IPMI"
    description = "Nmap's IPMI scripts: version detection and cipher-zero authentication bypass."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("ipmi", "asf-rmcp")
    service_label = "IPMI"
    family = "management"
    order = 51
    expected_flags = ("-sU", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "Full: version and cipher-zero bypass"),
                Choice("safe", "Safe: version and cipher-zero (both are read-only)"),
                Choice("minimal", "Minimal: version only"),
            ], default="all", production_default="safe",
               help="Both checks are read-only and safe for production systems. "
                    "'Minimal' skips the cipher-zero check if you only want version info."),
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
            raise ValueError("The IPMI module needs a host:port service target")
        scripts = ",".join("+" + s for s in CHECK_SCRIPTS[opts["checks"]])
        return ["nmap", "-sU", "-Pn", f"-{opts['timing']}", "-p", str(t.port), "--script", scripts,
                "-oX", "ipmi.xml", "-oN", "ipmi.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "ipmi.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"ipmi.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("ipmi.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("ipmi.xml is incomplete (the scan did not finish)")
        try:
            port_number = parse_target(target).port
        except ScopeError:
            port_number = None
        port = next((p for p in root.iter("port") if p.get("portid") == str(port_number)), None)
        if port is None:
            return ParseResult("empty", f"Nmap didn't report port {port_number}: nothing was tested. "
                               "Check the raw output.")
        state = port.find("state")
        if state is None or state.get("state") not in ("open", "open|filtered"):
            how = f"{state.get('state')} ({state.get('reason')})" if state is not None else "not open"
            return ParseResult("empty", f"Port {port_number} is {how}: nothing was tested.")

        outputs = {s.get("id"): (s.get("output") or "").strip() for s in port.findall("script")}
        findings: list[FindingData] = []
        parts: list[str] = []

        def add(title: str, severity: str, detail: str) -> None:
            findings.append(FindingData(title, severity, target, detail, "ipmi.txt"))

        # IPMI being exposed is itself notable
        add("IPMI/BMC service exposed", "unrated",
            "An IPMI Baseboard Management Controller is reachable on the network. "
            "IPMI gives low-level hardware control (power, console, BIOS). It should "
            "only be accessible from a dedicated management network.")
        parts.append("BMC reachable")

        # ipmi-version
        out = outputs.get(IPMI_VERSION)
        if out is not None:
            version = ""
            for line in out.splitlines():
                line = line.strip()
                if "version" in line.lower():
                    version = line
                    break
            if version:
                add(f"IPMI {version[:80]}", "info", f"ipmi-version:\n{out}")
                parts.append(version[:40])
            else:
                add("IPMI version information", "info", f"ipmi-version:\n{out}")

        # ipmi-cipher-zero
        out = outputs.get(IPMI_CIPHER_ZERO)
        if out is not None:
            lower = out.lower()
            if "vulnerable" in lower and "not vulnerable" not in lower:
                add("IPMI cipher-zero authentication bypass", "critical",
                    f"ipmi-cipher-zero: {out}\n"
                    "The BMC accepts cipher suite 0, which uses no authentication. "
                    "An attacker can gain full IPMI access without credentials, "
                    "including the ability to reset passwords, power-cycle the server, "
                    "and access the KVM console.")
                parts.append("CIPHER-ZERO VULNERABLE")
            elif "not vulnerable" in lower:
                parts.append("cipher-zero: not vulnerable")
            else:
                add("IPMI cipher-zero check", "info", f"ipmi-cipher-zero: {out}")

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = IpmiModule()
