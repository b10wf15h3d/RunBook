"""SIP: Nmap's sip-methods script against one VoIP signalling service.

Offered the services Nmap identified as sip or sips (usually UDP 5060). The script is prefixed with "+"
so it runs on the identified port whatever its number, and accepts_guessed is set because Nmap usually
names SIP from the port table rather than confirming it with a UDP -sV probe.

This targets UDP SIP, which is by far the common case; like the other UDP modules it needs Nmap's raw
sockets (capabilities or the sudo rule). TCP SIP (5060/5061) is left to a manual check.

Findings:
- A reachable SIP service is itself worth noting: exposed VoIP signalling invites user/extension
  enumeration and toll fraud, and should normally sit on an internal or provider network.
- sip-methods lists the SIP methods the server accepts (OPTIONS, INVITE, REGISTER, ...). A server that
  answers OPTIONS unauthenticated confirms it is live and hints at what it supports.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args, udp_blocked, udp_scan_command

SIP_METHODS = "sip-methods"


class SipModule(Module):
    id = "sip"
    name = "SIP"
    description = "Nmap's sip-methods script: detects a VoIP signalling service and the methods it accepts."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("sip", "sips")
    service_label = "SIP"
    protocols = ("udp",)
    accepts_guessed = True
    family = "voip"
    order = 52
    expected_flags = ("-sU", "-Pn", "-p", "--script", "-oX", "-oN", "--privileged")

    def options(self) -> list[Option]:
        return [
            Option("timing", "Timing", [
                Choice("T2", "Polite (-T2)"),
                Choice("T3", "Normal (-T3)"),
            ], default="T2", help="sip-methods sends one OPTIONS request. Read-only."),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The SIP module needs a host:port service target")
        return udp_scan_command() + ["-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                "--script", "+" + SIP_METHODS, "-oX", "sip.xml", "-oN", "sip.txt", t.host]

    def blocked(self, opts: dict[str, str]) -> list[str]:
        return udp_blocked()

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "sip.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"sip.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("sip.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("sip.xml is incomplete (the scan did not finish)")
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
            findings.append(FindingData(title, severity, target, detail, "sip.txt"))

        out = outputs.get(SIP_METHODS)
        # An open UDP port that never replies looks the same as a filtered one: don't call it exposed.
        if state.get("state") != "open" and not out:
            return ParseResult("empty", f"Port {port_number} didn't answer ({state.get('state')}): it may be "
                               "filtered. Nothing was confirmed.")

        add("SIP/VoIP service exposed", "unrated",
            "A SIP signalling service is reachable. Exposed VoIP invites extension and user enumeration, "
            "registration abuse and toll fraud, and should normally be restricted to an internal or "
            "provider network. Enumerate extensions with svwar/svmap (SIPVicious) as a manual follow-up.")
        parts.append("SIP reachable")

        if out:
            add("SIP methods allowed", "info", f"sip-methods:\n{out}")
            methods = [m.strip() for m in out.replace("\n", ",").split(",") if m.strip()]
            if methods:
                parts.append(", ".join(methods[:8]) + (" …" if len(methods) > 8 else ""))

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = SipModule()
