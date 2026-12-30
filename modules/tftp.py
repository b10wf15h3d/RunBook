"""TFTP: Nmap's tftp-enum script against one TFTP service.

Offered the services Nmap identified as tftp (UDP 69), and open 69/udp Nmap only named from the port
table (accepts_guessed, since UDP services are often only guessed). Runs as a UDP scan, so it needs
nmap's capabilities or the sudo rule like the other UDP modules.

tftp-enum requests a built-in list of common filenames (read-only). TFTP has no authentication, so any
file the server will hand over is readable by anyone who can reach it.

Findings:
- A reachable TFTP service is reported as unrated (TFTP is unauthenticated; whether it should be exposed
  depends on the engagement).
- Any files tftp-enum retrieved are listed with it — configuration or firmware files are often sensitive.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args, nmap_needs_sudo, udp_blocked


CONFIG_FILE = re.compile(r"(?i)confg?\b|config|running|startup|passw|secret|backup|"
                         r"\.(?:cfg|cnf|conf|ini|xml|bak|key|pem|pcf)$")


class TftpModule(Module):
    id = "tftp"
    name = "TFTP"
    description = "Nmap's tftp-enum: reachable TFTP service and readable common files."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("tftp",)
    service_label = "TFTP"
    protocols = ("udp",)
    accepts_guessed = True
    family = "files"
    order = 67
    expected_flags = ("-sU", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [Option("timing", "Timing", [Choice("T2", "Polite (-T2)"), Choice("T3", "Normal (-T3)")], default="T2")]

    def blocked(self, opts: dict[str, str]) -> list[str]:
        return udp_blocked()

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The TFTP module needs a host:port service target")
        base = ["sudo", "-n", "nmap", "-sU"] if nmap_needs_sudo() else ["nmap", "-sU", "--privileged"]
        return base + ["-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                       "--script", "+tftp-enum", "-oX", "tftp.xml", "-oN", "tftp.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "tftp.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"tftp.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("tftp.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("tftp.xml is incomplete (the scan did not finish)")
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
        findings = [FindingData("TFTP service exposed", "unrated", target,
                                "A TFTP service answered. TFTP has no authentication, so any file it serves is "
                                "readable by anyone who can reach it. Try downloading device configuration or "
                                "firmware by name.", "tftp.txt")]
        out = outputs.get("tftp-enum")
        if out:
            # The script prints one file name to a line, and nothing else.
            files = [line.strip() for line in out.splitlines()
                     if line.strip() and not line.strip().startswith("ERROR")]
            configs = [name for name in files if CONFIG_FILE.search(name)]
            detail = f"tftp-enum:\n{out}"
            if configs:
                detail += ("\n\nThese look like configuration or key files, which often hold passwords: "
                           f"{', '.join(configs[:20])}. Download them and check.")
            findings.append(FindingData(f"TFTP files readable: {len(files)}" if files else "TFTP enumeration output",
                                        "unrated" if files else "info", target, detail, "tftp.txt"))
            return ParseResult("ok", f"TFTP exposed{f', {len(files)} file(s)' if files else ''}", findings)
        return ParseResult("ok", "TFTP exposed", findings)


module = TftpModule()
