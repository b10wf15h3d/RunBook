"""MongoDB: Nmap's MongoDB scripts against one database service: server info and
unauthenticated database listing.

Offered the services Nmap identified as mongodb or mongod (usually TCP 27017). The scripts
are prefixed with "+" so they run on the identified port whatever its number.

Findings:
- mongodb-info retrieves the MongoDB server version, build info, and server status.
- mongodb-databases lists all databases accessible without authentication, including their
  sizes. Unauthenticated database access is flagged as high.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args

MONGO_INFO = "mongodb-info"
MONGO_DBS = "mongodb-databases"

CHECK_SCRIPTS = {
    "all":     [MONGO_INFO, MONGO_DBS],
    "safe":    [MONGO_INFO],
}


# MongoDB's own refusal ("errmsg = ... requires authentication", code 13), or the script's failed login.
DENIED = re.compile(r"(?im)^\s*(?:errmsg|codeName) = .*(?:auth|unauthorized)|^\s*code = 13\s*$|"
                    r"requires authentication|not authorized|authentication failed")


class MongodbModule(Module):
    id = "mongodb"
    name = "MongoDB"
    description = "Nmap's MongoDB scripts: server info and unauthenticated database listing."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("mongodb", "mongod")
    service_label = "MongoDB"
    family = "databases"
    order = 57
    expected_flags = ("-sT", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "Full: info and database listing"),
                Choice("safe", "Safe: info only (no database listing)"),
            ], default="safe",
               help="The database listing enumerates all databases without authentication. "
                    "'Safe' skips it."),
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
            raise ValueError("The MongoDB module needs a host:port service target")
        scripts = ",".join("+" + s for s in CHECK_SCRIPTS[opts["checks"]])
        return ["nmap", "-sT", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port), "--script", scripts,
                "-oX", "mongodb.xml", "-oN", "mongodb.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "mongodb.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"mongodb.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("mongodb.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("mongodb.xml is incomplete (the scan did not finish)")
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
            findings.append(FindingData(title, severity, target, detail, "mongodb.txt"))

        # mongodb-info
        out = outputs.get(MONGO_INFO)
        if out is not None:
            info = {}
            for line in out.splitlines():
                line = line.strip()
                if ":" in line:
                    key, _, value = line.partition(":")
                    info[key.strip().lower()] = value.strip()

            version = info.get("version", "") or info.get("gitversion", "")
            title_parts = ["MongoDB server info"]
            if version:
                title_parts.append(f"v{version[:30]}")
                parts.append(f"v{version[:30]}")

            add(": ".join(title_parts), "info", f"mongodb-info:\n{out}")

        # mongodb-databases
        out = outputs.get(MONGO_DBS)
        inconclusive = False
        if out is not None:
            # The script prints a nested table in which each database has exactly one "name = X" line. That
            # list is looked for first, so a database called "auth" doesn't read as "authentication required".
            db_names = re.findall(r"(?m)^\s*name\s*=\s*(\S+)", out)
            if db_names:
                listed = ", ".join(db_names[:20]) + (" …" if len(db_names) > 20 else "")
                add("MongoDB: unauthenticated database access", "high",
                    f"mongodb-databases:\n{out}\n\n"
                    f"{len(db_names)} database(s) accessible without authentication "
                    f"({listed}). An attacker can read and modify all data.")
                parts.append(f"NO AUTH — {len(db_names)} databases exposed")
            elif DENIED.search(out):
                add("MongoDB: authentication required", "info", f"mongodb-databases: {out}")
                parts.append("auth required")
            else:
                add("MongoDB database listing inconclusive", "info", f"mongodb-databases:\n{out}")
                inconclusive = True

        if not findings:
            return ParseResult("empty", "No MongoDB results: the scripts didn't run or gave no answer. "
                               "Check the raw output.", findings)

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        if inconclusive:
            return ParseResult("partial", "Couldn't tell whether listing databases needs authentication: check the "
                               f"raw output. {summary}", findings)
        return ParseResult("ok", summary, findings)


module = MongodbModule()
