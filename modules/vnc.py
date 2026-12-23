"""VNC: Nmap's VNC scripts against one remote-access service: server info, desktop title,
and known vulnerabilities (RealVNC authentication bypass CVE-2006-2369).

Offered the services Nmap identified as vnc (usually TCP 5900-5906). The scripts are prefixed
with "+" so they run on the identified port whatever its number.

Findings:
- vnc-info reports the VNC protocol version and authentication types. No authentication
  required is flagged as high.
- vnc-title grabs the desktop title shown by the VNC server, which often reveals the hostname,
  logged-in user or operating system.
- realvnc-auth-bypass checks for the RealVNC 4.1.1 authentication bypass (CVE-2006-2369).
  A vulnerable server accepts connections with no password.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

VNC_INFO = "vnc-info"
VNC_TITLE = "vnc-title"
REALVNC_BYPASS = "realvnc-auth-bypass"

CHECK_SCRIPTS = {
    "all":     [VNC_INFO, VNC_TITLE, REALVNC_BYPASS],
    "safe":    [VNC_INFO, VNC_TITLE],
    "minimal": [VNC_INFO],
}


class VncModule(Module):
    id = "vnc"
    name = "VNC"
    description = "Nmap's VNC scripts: server info, desktop title, and authentication bypass check."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("vnc",)
    service_label = "VNC"
    family = "remote"
    order = 43
    expected_flags = ("-sT", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "Full: info, title and RealVNC auth bypass"),
                Choice("safe", "Safe: info and title only"),
                Choice("minimal", "Minimal: info only"),
            ], default="all", production_default="safe",
               help="The RealVNC auth bypass script sends a crafted authentication "
                    "packet. 'Safe' skips it on production targets."),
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
            raise ValueError("The VNC module needs a host:port service target")
        scripts = ",".join("+" + s for s in CHECK_SCRIPTS[opts["checks"]])
        return ["nmap", "-sT", "-Pn", f"-{opts['timing']}", "-p", str(t.port), "--script", scripts,
                "-oX", "vnc.xml", "-oN", "vnc.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "vnc.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"vnc.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("vnc.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("vnc.xml is incomplete (the scan did not finish)")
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
            findings.append(FindingData(title, severity, target, detail, "vnc.txt"))

        # vnc-info
        out = outputs.get(VNC_INFO)
        if out is not None:
            # Check for no-auth
            if "none" in out.lower() and "authentication" in out.lower():
                add("VNC: no authentication required", "high",
                    f"vnc-info:\n{out}\n"
                    "The VNC server accepts connections without a password. "
                    "Anyone who can reach the port gets full desktop access.")
                parts.append("NO AUTH")
            else:
                add("VNC server information", "info", f"vnc-info:\n{out}")
                parts.append("info collected")

        # vnc-title
        out = outputs.get(VNC_TITLE)
        if out is not None:
            title_text = out.strip()
            if title_text and "ERROR" not in title_text.upper():
                add(f"VNC desktop title: {title_text[:100]}", "info",
                    f"vnc-title: {title_text}")
                parts.append(f"title: {title_text[:40]}")

        # realvnc-auth-bypass
        out = outputs.get(REALVNC_BYPASS)
        if out is not None:
            lower = out.lower()
            if "vulnerable" in lower and "not vulnerable" not in lower:
                add("RealVNC authentication bypass (CVE-2006-2369)", "critical",
                    f"realvnc-auth-bypass: {out}\n"
                    "The VNC server is vulnerable to the RealVNC 4.1.1 authentication bypass. "
                    "An attacker can connect without credentials and gain full desktop access.")
                parts.append("RealVNC bypass VULNERABLE")
            elif "not vulnerable" in lower:
                parts.append("RealVNC bypass: not vulnerable")

        if not findings:
            return ParseResult("empty", "No VNC results: the scripts didn't run or gave no answer. "
                               "Check the raw output.", findings)

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = VncModule()
