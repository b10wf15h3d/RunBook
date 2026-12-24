"""NTP: Nmap's NTP scripts against one name-and-time service: server information and
monlist amplification check.

Offered the services Nmap identified as ntp (usually UDP 123). The scripts are prefixed
with "+" so they run on the identified port whatever its number.

Findings:
- ntp-info retrieves system information from the NTP server (version, processor, system,
  reference ID, stratum).
- ntp-monlist requests the monitor list from the NTP server. If monlist is enabled, the server
  can be abused for DDoS amplification attacks. This is a well-known misconfiguration
  (CVE-2013-5211).
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args
from modules.nmap import udp_blocked, udp_scan_command

NTP_INFO = "ntp-info"
NTP_MONLIST = "ntp-monlist"

CHECK_SCRIPTS = {
    "all":     [NTP_INFO, NTP_MONLIST],
    "safe":    [NTP_INFO],
    "minimal": [NTP_INFO],
}


class NtpModule(Module):
    id = "ntp"
    name = "NTP"
    description = "Nmap's NTP scripts: server info and monlist amplification check."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("ntp",)
    service_label = "NTP"
    protocols = ("udp",)
    family = "names"
    order = 60
    expected_flags = ("-sU", "-Pn", "-p", "--script", "-oX", "-oN", "--privileged")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "Full: info and monlist amplification check"),
                Choice("safe", "Safe: info only (no monlist)"),
                Choice("minimal", "Minimal: info only"),
            ], default="safe",
               help="The monlist check requests the NTP monitor list. On misconfigured servers "
                    "this can return a large response. 'Safe' skips it."),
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
            raise ValueError("The NTP module needs a host:port service target")
        scripts = ",".join("+" + s for s in CHECK_SCRIPTS[opts["checks"]])
        return udp_scan_command() + ["-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port), "--script", scripts,
                "-oX", "ntp.xml", "-oN", "ntp.txt", t.host]

    def blocked(self, opts: dict[str, str]) -> list[str]:
        return udp_blocked()

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "ntp.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"ntp.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("ntp.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("ntp.xml is incomplete (the scan did not finish)")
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
            findings.append(FindingData(title, severity, target, detail, "ntp.txt"))

        # ntp-info
        out = outputs.get(NTP_INFO)
        if out is not None:
            info_items = {}
            for line in out.splitlines():
                line = line.strip()
                if ":" in line:
                    key, _, value = line.partition(":")
                    info_items[key.strip()] = value.strip()

            if info_items:
                detail_lines = [f"  {k}: {v}" for k, v in info_items.items()]
                version = info_items.get("version", "")
                stratum = info_items.get("stratum", "")
                title_parts = ["NTP server info"]
                if version:
                    title_parts.append(version[:60])
                add(": ".join(title_parts), "info",
                    "ntp-info:\n" + "\n".join(detail_lines))
                if version:
                    parts.append(f"version: {version[:30]}")
                if stratum:
                    parts.append(f"stratum {stratum}")

        # ntp-monlist
        out = outputs.get(NTP_MONLIST)
        if out is not None:
            lower = out.lower()
            if "error" in lower or "timed out" in lower:
                add("NTP monlist: not available", "info",
                    f"ntp-monlist: {out}")
                parts.append("monlist disabled")
            else:
                # Count the number of entries returned
                entry_lines = [l for l in out.splitlines()
                               if l.strip() and not l.strip().startswith("Target") and ":" not in l[:5]]
                n_entries = len(entry_lines)
                if n_entries > 0:
                    add("NTP monlist enabled (DDoS amplification risk)", "medium",
                        f"ntp-monlist: {n_entries} entries returned.\n"
                        f"The NTP server responds to monlist queries (CVE-2013-5211). "
                        f"This can be abused for DDoS amplification attacks with a "
                        f"bandwidth amplification factor up to 556x.\n\n{out[:2000]}")
                    parts.append(f"monlist: {n_entries} entries (AMPLIFICATION RISK)")
                else:
                    add("NTP monlist response", "info", f"ntp-monlist:\n{out}")
                    parts.append("monlist checked")

        if not findings:
            return ParseResult("empty", "No NTP results: the scripts didn't run or gave no answer. "
                               "Check the raw output.", findings)

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = NtpModule()
