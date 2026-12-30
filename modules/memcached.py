"""Memcached: Nmap's memcached-info script against one data-cache service.

Offered the services Nmap identified as memcached or memcache (usually TCP 11211). The script is
prefixed with "+" so it runs on the identified port whatever its number. accepts_guessed is set
because Nmap often names 11211 from the port table ("memcache") without confirming it with -sV.

Only the TCP info check is run. Memcached also listens on 11211/udp by default, which is a well-known
reflection/amplification vector, but the data check itself is TCP.

Findings:
- memcached-info returns server version, uptime, connection and item statistics. Memcached has no
  authentication by default (SASL is rarely enabled), so a server that answers this unauthenticated
  request exposes everything cached in it (sessions, tokens, query results); that is flagged high.
"""
from __future__ import annotations

import re
from pathlib import Path
import xml.etree.ElementTree as ET

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args

MEMCACHED_INFO = "memcached-info"


class MemcachedModule(Module):
    id = "memcached"
    name = "Memcached"
    description = "Nmap's memcached-info script: server statistics and unauthenticated access detection."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("memcached", "memcache")
    service_label = "Memcached"
    accepts_guessed = True
    family = "databases"
    order = 58
    expected_flags = ("-sT", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("timing", "Timing", [
                Choice("T2", "Polite (-T2)"),
                Choice("T3", "Normal (-T3)"),
            ], default="T2", help="memcached-info is read-only and safe for live systems."),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The Memcached module needs a host:port service target")
        return ["nmap", "-sT", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                "--script", "+" + MEMCACHED_INFO, "-oX", "memcached.xml", "-oN", "memcached.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "memcached.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"memcached.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("memcached.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("memcached.xml is incomplete (the scan did not finish)")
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
            findings.append(FindingData(title, severity, target, detail, "memcached.txt"))

        out = outputs.get(MEMCACHED_INFO)
        if out:
            # nmap's memcached-info prints "Server version" with a colon or aligned with spaces, depending
            # on version, so pull the version out with a tolerant regex rather than brittle key parsing.
            m = re.search(r"server version[:\s]+([\w.]+)", out, re.I)
            version = m[1] if m else ""
            add("Memcached: unauthenticated access", "high",
                f"memcached-info:\n{out}\n\n"
                "The server returned its statistics to an unauthenticated request. Memcached has no "
                "authentication unless SASL is enabled, so anyone who can reach this port can read and "
                "overwrite every cached item (which often includes session data and credentials), and "
                "the UDP port can be abused for reflection attacks.")
            parts.append("NO AUTH")
            if version:
                add(f"Memcached server info: v{version[:30]}", "info", f"memcached-info:\n{out}")
                parts.append(f"v{version[:30]}")
        elif not self.crashed_scripts(folder):
            add("Memcached: no response to memcached-info", "info",
                "The memcached-info script returned no output. The port is open but didn't answer the "
                "probe; it may require SASL authentication, or not be Memcached.")
            parts.append("no script output")

        if not findings:
            return ParseResult("empty", "No Memcached results. Check the raw output.")
        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = MemcachedModule()
