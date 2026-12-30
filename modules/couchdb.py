"""CouchDB: Nmap's CouchDB scripts against one database service: server stats and the list of
databases readable without a login.

CouchDB speaks HTTP, so when Nmap confirms it with -sV it is recorded as a web service (and the web
tools get it as a URL too). This module is still offered it as a host:port target: it matches the
database by its well-known port (5984, or 6984 for TLS) as well as by the "couchdb" name Nmap gives it
from the port table, so the dedicated unauthenticated-access check runs whether or not -sV fired.

Findings:
- couchdb-stats returns server statistics (requests, versions, uptime).
- couchdb-databases lists every database on the server. On a CouchDB left open (the historical default,
  and still common), this succeeds without a login and exposes all data; that is flagged high.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args

COUCHDB_STATS = "couchdb-stats"
COUCHDB_DATABASES = "couchdb-databases"

CHECK_SCRIPTS = {
    "all":     [COUCHDB_STATS, COUCHDB_DATABASES],
    "safe":    [COUCHDB_STATS],
}


DENIED = re.compile(r'(?i)\berror"?\s*[=:]\s*"?(?:unauthorized|forbidden)')


class CouchdbModule(Module):
    id = "couchdb"
    name = "CouchDB"
    description = "Nmap's CouchDB scripts: server stats and databases listed without a login."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("couchdb",)
    service_ports = (5984, 6984)
    service_label = "CouchDB"
    accepts_guessed = True
    family = "databases"
    order = 59
    expected_flags = ("-sT", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "Full: stats and database listing"),
                Choice("safe", "Safe: stats only (no database listing)"),
            ], default="safe",
               help="The database listing enumerates every database without authentication. 'Safe' skips it."),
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
            raise ValueError("The CouchDB module needs a host:port service target")
        scripts = ",".join("+" + s for s in CHECK_SCRIPTS[opts["checks"]])
        return ["nmap", "-sT", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                "--script", scripts, "-oX", "couchdb.xml", "-oN", "couchdb.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "couchdb.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"couchdb.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("couchdb.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("couchdb.xml is incomplete (the scan did not finish)")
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
            findings.append(FindingData(title, severity, target, detail, "couchdb.txt"))

        out = outputs.get(COUCHDB_STATS)
        if out:
            version = ""
            m = re.search(r'"?version"?\s*[=:]\s*"?([\w.]+)', out)
            if m:
                version = m[1]
            add("CouchDB server info" + (f": v{version}" if version else ""), "info",
                f"couchdb-stats:\n{out}")
            if version:
                parts.append(f"v{version}")

        out = outputs.get(COUCHDB_DATABASES)
        inconclusive = False
        if out is not None:
            # The script numbers the database names: "1 = customers". A refusal is CouchDB's own reply,
            # "error = unauthorized". Anything else (an HTML error page, no data) proves neither.
            names = re.findall(r"(?m)^\s*\d+ = (\S+)\s*$", out)
            if names:
                listed = ", ".join(names[:20]) + (" …" if len(names) > 20 else "")
                add("CouchDB: unauthenticated database access", "high",
                    f"couchdb-databases:\n{out}\n\n"
                    f"{len(names)} database(s) are readable without authentication ({listed}). "
                    "An attacker can read and modify all data, and an open admin ('admin party') "
                    "CouchDB can be taken over entirely.")
                parts.append(f"NO AUTH — {len(names)} databases exposed")
            elif DENIED.search(out):
                add("CouchDB: authentication required", "info", f"couchdb-databases:\n{out}")
                parts.append("auth required")
            else:
                add("CouchDB database listing inconclusive", "info", f"couchdb-databases:\n{out}")
                inconclusive = True

        if not findings:
            return ParseResult("empty", "No CouchDB results: the scripts didn't run or gave no answer. "
                               "Check the raw output.", findings)

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        if inconclusive:
            return ParseResult("partial", "Couldn't tell whether listing databases needs authentication: check the "
                               f"raw output. {summary}", findings)
        return ParseResult("ok", summary, findings)


module = CouchdbModule()
