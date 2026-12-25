"""Cassandra: Nmap's cassandra-info script against one database service.

Offered the services Nmap identified as cassandra (the Thrift interface, usually TCP 9160; the native
CQL port is 9042), and any open 9042/9160 Nmap only named from the port table (accepts_guessed). The
script is prefixed with "+" so it runs on the identified port whatever its number.

Findings:
- cassandra-info reads the cluster name and version over the Thrift interface without authentication.
  When it answers, that unauthenticated access is flagged as high (an attacker can read and write data);
  the cluster name and version are reported with it.

Not captured from a real run: Cassandra couldn't be stood up where RunBook was developed. The parser
follows cassandra-info's documented NSE output; check the first job's results against raw cassandra.txt.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args

CASSANDRA_INFO = "cassandra-info"


class CassandraModule(Module):
    id = "cassandra"
    name = "Cassandra"
    description = "Nmap's cassandra-info script: cluster info and unauthenticated Thrift access."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("cassandra",)
    service_label = "Cassandra"
    service_ports = (9042, 9160)
    accepts_guessed = True
    family = "databases"
    order = 59
    expected_flags = ("-sT", "-sV", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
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
            raise ValueError("The Cassandra module needs a host:port service target")
        return ["nmap", "-sT", "-sV", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                "--script", "+" + CASSANDRA_INFO, "-oX", "cassandra.xml", "-oN", "cassandra.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "cassandra.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"cassandra.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("cassandra.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("cassandra.xml is incomplete (the scan did not finish)")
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
        out = outputs.get(CASSANDRA_INFO)
        findings: list[FindingData] = []
        if out:
            info = {}
            for line in out.splitlines():
                if ":" in line:
                    key, _, value = line.partition(":")
                    info[key.strip().lower()] = value.strip()
            cluster = info.get("cluster name", "") or info.get("cluster", "")
            version = info.get("version", "")
            label = " ".join(p for p in (f"v{version}" if version else "", cluster) if p)
            findings.append(FindingData(
                "Cassandra: unauthenticated access" + (f" ({label})" if label else ""), "high", target,
                f"cassandra-info:\n{out}\n\nThe Cassandra Thrift interface answered without authentication. "
                "An attacker who can reach it can read and modify data.", "cassandra.txt"))
            return ParseResult("ok", f"NO AUTH{f' — {label}' if label else ''}", findings)

        return ParseResult("empty", "No cassandra-info output: the service may require authentication, speak only "
                           "CQL (9042) rather than Thrift, or not be Cassandra. Check the raw output.", findings)


module = CassandraModule()
