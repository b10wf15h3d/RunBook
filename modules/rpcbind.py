"""rpcbind / portmapper: Nmap's rpcinfo script against one rpcbind service.

Offered the services Nmap identified as rpcbind (TCP 111), and open 111 Nmap only named from the port
table (accepts_guessed). rpcinfo asks the portmapper which RPC programs are registered and on which
ports (read-only) — the standard way to find NFS, NIS, mountd, rquotad and other ONC-RPC services that
may themselves be exposed. NetExec's NFS module already covers NFS shares; this maps the whole RPC
surface a portmapper advertises.

Findings:
- The RPC programs rpcbind advertises are reported as info (each is a service to assess separately).
- A reachable portmapper is noted as unrated: it discloses the RPC services behind it and is a common
  amplification source, so it usually shouldn't be exposed.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args


class RpcbindModule(Module):
    id = "rpcbind"
    name = "rpcbind / portmapper"
    description = "Nmap's rpcinfo: the ONC-RPC programs a portmapper advertises."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("rpcbind", "portmapper", "sunrpc")
    service_label = "rpcbind"
    service_ports = (111,)
    accepts_guessed = True
    family = "files"
    order = 66
    expected_flags = ("-sT", "-sV", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [Option("timing", "Timing", [Choice("T2", "Polite (-T2)"), Choice("T3", "Normal (-T3)")], default="T2")]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The rpcbind module needs a host:port service target")
        return ["nmap", "-sT", "-sV", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                "--script", "+rpcinfo", "-oX", "rpcbind.xml", "-oN", "rpcbind.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "rpcbind.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"rpcbind.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("rpcbind.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("rpcbind.xml is incomplete (the scan did not finish)")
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

        out = next(((s.get("output") or "").strip() for s in port.findall("script") if s.get("id") == "rpcinfo"), "")
        if not out:
            return ParseResult("empty", "No rpcinfo output: the portmapper didn't answer. Check the raw output.")
        # Each registered program is a line naming a program (e.g. "100003  3,4  2049/tcp  nfs").
        programs = sorted({parts[-1] for line in out.splitlines()
                           if (parts := line.split()) and parts[0].isdigit() and len(parts) >= 2})
        findings = [FindingData("rpcbind / portmapper exposed", "unrated", target,
                                "The portmapper answered an rpcinfo query, disclosing the RPC services behind it. "
                                "rpcbind is a common reflection/amplification source and usually shouldn't be "
                                f"exposed.\n\nrpcinfo:\n{out}", "rpcbind.txt")]
        if programs:
            findings.append(FindingData(f"RPC programs registered: {', '.join(programs)[:80]}", "info", target,
                                        f"rpcinfo:\n{out}\n\nAssess each exposed RPC service separately "
                                        "(NFS has its own module).", "rpcbind.txt"))
        return ParseResult("ok", f"rpcbind exposed{f', {len(programs)} program(s)' if programs else ''}", findings)


module = RpcbindModule()
