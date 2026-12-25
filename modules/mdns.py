"""mDNS / DNS-SD: Nmap's dns-service-discovery script against one mDNS service.

Offered the services Nmap identified as mdns or zeroconf (UDP 5353), and open 5353/udp Nmap only named
from the port table (accepts_guessed). Runs as a UDP scan, so it needs nmap's capabilities or the sudo
rule.

dns-service-discovery sends a multicast-DNS service-discovery query (read-only). An mDNS responder
reachable from outside its subnet discloses the services the host advertises (AirPlay, printers, SSH,
device models) and often its hostname and addresses.

Findings:
- The advertised services are reported as info.
- mDNS answering from the testing position is noted as unrated (mDNS is meant for the local link; a
  responder reachable from elsewhere discloses the host and can be used for amplification).
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args, nmap_needs_sudo, udp_blocked


class MdnsModule(Module):
    id = "mdns"
    name = "mDNS / DNS-SD"
    description = "Nmap's dns-service-discovery: services an mDNS responder advertises."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("mdns", "zeroconf")
    service_label = "mDNS"
    protocols = ("udp",)
    accepts_guessed = True
    family = "names"
    order = 69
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
            raise ValueError("The mDNS module needs a host:port service target")
        base = ["sudo", "-n", "nmap", "-sU"] if nmap_needs_sudo() else ["nmap", "-sU", "--privileged"]
        return base + ["-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                       "--script", "+dns-service-discovery", "-oX", "mdns.xml", "-oN", "mdns.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "mdns.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"mdns.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("mdns.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("mdns.xml is incomplete (the scan did not finish)")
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

        out = next(((s.get("output") or "").strip() for s in port.findall("script")
                    if s.get("id") == "dns-service-discovery"), "")
        if not out:
            return ParseResult("empty", "No DNS-SD output: the mDNS responder didn't answer. Check the raw output.")
        services = [line.strip() for line in out.splitlines() if "/" in line and ":" in line]
        findings = [FindingData("mDNS responder exposed", "unrated", target,
                                "An mDNS/DNS-SD responder answered a service-discovery query. mDNS is meant for the "
                                "local link; a responder reachable from here discloses the host's advertised "
                                f"services and can be abused for amplification.\n\ndns-service-discovery:\n{out}",
                                "mdns.txt"),
                    FindingData(f"mDNS services advertised: {len(services)}" if services else "mDNS output",
                                "info", target, f"dns-service-discovery:\n{out}", "mdns.txt")]
        return ParseResult("ok", f"mDNS exposed{f', {len(services)} service(s)' if services else ''}", findings)


module = MdnsModule()
