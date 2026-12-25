"""NetBIOS name service: Nmap's nbstat script against one NetBIOS-NS service.

Offered the services Nmap identified as netbios-ns (UDP 137), and open 137/udp Nmap only named from the
port table (accepts_guessed). Runs as a UDP scan, so it needs nmap's capabilities or the sudo rule.

nbstat sends a NetBIOS node-status request (read-only). An exposed NetBIOS name service leaks the host's
NetBIOS name, workgroup/domain and MAC address to anyone who can reach it.

Findings:
- The NetBIOS name, workgroup/domain and MAC address are reported as info.
- The service being reachable from the testing position is noted as unrated (NetBIOS should not be
  exposed to untrusted networks).
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args, nmap_needs_sudo, udp_blocked


class NetbiosModule(Module):
    id = "netbios"
    name = "NetBIOS name service"
    description = "Nmap's nbstat: NetBIOS name, workgroup/domain and MAC address."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("netbios-ns",)
    service_label = "NetBIOS-NS"
    protocols = ("udp",)
    accepts_guessed = True
    family = "names"
    order = 68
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
            raise ValueError("The NetBIOS module needs a host:port service target")
        base = ["sudo", "-n", "nmap", "-sU"] if nmap_needs_sudo() else ["nmap", "-sU", "--privileged"]
        return base + ["-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                       "--script", "+nbstat", "-oX", "netbios.xml", "-oN", "netbios.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "netbios.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"netbios.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("netbios.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("netbios.xml is incomplete (the scan did not finish)")
        try:
            port_number = parse_target(target).port
        except ScopeError:
            port_number = None
        host_el = next((h for h in root.findall("host")), None)
        port = next((p for p in root.iter("port") if p.get("portid") == str(port_number)), None)
        # nbstat is a host script, so its output can be under <hostscript> rather than the port.
        host_scripts = {s.get("id"): (s.get("output") or "").strip()
                        for s in (host_el.findall("hostscript/script") if host_el is not None else [])}
        if port is None and "nbstat" not in host_scripts:
            return ParseResult("empty", f"Nmap didn't report port {port_number}: nothing was tested. "
                               "Check the raw output.")
        if port is not None:
            state = port.find("state")
            if state is not None and state.get("state") == "open|filtered" and "nbstat" not in host_scripts:
                return ParseResult("empty", f"Port {port_number} is open|filtered (no response): nothing tested.")
            for s in port.findall("script"):
                host_scripts.setdefault(s.get("id"), (s.get("output") or "").strip())

        out = host_scripts.get("nbstat")
        if not out:
            return ParseResult("empty", "No nbstat output: the NetBIOS name service didn't answer. "
                               "Check the raw output.")
        findings = [FindingData("NetBIOS name service exposed", "unrated", target,
                                "The NetBIOS name service answered a node-status request and leaked host "
                                f"identity information:\n\nnbstat:\n{out}", "netbios.txt"),
                    FindingData("NetBIOS host information", "info", target, f"nbstat:\n{out}", "netbios.txt")]
        name = next((line for line in out.splitlines() if "name:" in line.lower()), "")
        return ParseResult("ok", f"NetBIOS exposed{f' — {name.strip()}' if name else ''}", findings)


module = NetbiosModule()
