"""MySQL: Nmap's MySQL scripts against one database service: server info (mysql-info),
empty password check (mysql-empty-password), user enumeration (mysql-enum), and
authentication bypass CVE-2012-2122 (mysql-vuln-cve2012-2122).

Offered for services Nmap identified as mysql. The scripts are prefixed with "+" so they
run on the identified port whatever its number (not only 3306).

Findings:
- Empty root or anonymous passwords are flagged as high severity.
- mysql-enum user enumeration (timing-based) is flagged as medium — it reveals valid accounts.
- CVE-2012-2122 authentication bypass is flagged as critical.
- mysql-info reports server version and capabilities as info.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args

INFO = "mysql-info"
EMPTY_PW = "mysql-empty-password"
ENUM = "mysql-enum"
VULN_CVE = "mysql-vuln-cve2012-2122"

CHECK_SCRIPTS = {
    "all":  [INFO, EMPTY_PW, ENUM, VULN_CVE],
    "safe": [INFO, EMPTY_PW],
    "info": [INFO],
}


class MysqlModule(Module):
    id = "mysql"
    name = "MySQL"
    description = "Nmap's MySQL scripts: server info, empty passwords, user enumeration, and CVE-2012-2122."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("mysql",)
    service_label = "MySQL"
    family = "databases"
    order = 60
    expected_flags = ("-sT", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "Full: info, empty passwords, user enumeration, and CVE-2012-2122"),
                Choice("safe", "Safe: server info and empty password check only"),
                Choice("info", "Minimal: server info only"),
            ], default="safe",
               help="The 'full' set includes mysql-enum (timing-based user enumeration that makes "
                    "many connection attempts) and mysql-vuln-cve2012-2122 (authentication bypass "
                    "that makes ~1500 connection attempts). 'Safe' avoids those intrusive checks."),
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
            raise ValueError("The MySQL module needs a host:port service target")
        scripts = ",".join("+" + s for s in CHECK_SCRIPTS[opts["checks"]])
        return ["nmap", "-sT", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port), "--script", scripts,
                "-oX", "mysql.xml", "-oN", "mysql.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "mysql.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"mysql.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("mysql.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("mysql.xml is incomplete (the scan did not finish)")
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
            findings.append(FindingData(title, severity, target, detail, "mysql.txt"))

        # mysql-info: server version and capabilities
        out = outputs.get(INFO)
        if out is not None:
            # Extract version if present
            version = ""
            for line in out.splitlines():
                line = line.strip()
                if line.lower().startswith("version:"):
                    version = line.split(":", 1)[1].strip()
                    break
            title = f"MySQL server info: {version}" if version else "MySQL server info"
            add(title, "info", f"mysql-info:\n{out}")
            if version:
                parts.append(f"version {version}")

        # mysql-empty-password: empty root/anonymous passwords
        out = outputs.get(EMPTY_PW)
        if out is not None:
            accounts = []
            for line in out.splitlines():
                line = line.strip()
                if "empty password" in line.lower():
                    accounts.append(line)
            if accounts:
                detail = "mysql-empty-password:\n" + "\n".join(accounts)
                if any("root" in a.lower() for a in accounts):
                    add("MySQL root has empty password", "high",
                        detail + "\nThe MySQL root account has no password set. "
                        "This allows unauthenticated administrative access.")
                    parts.append("root empty password")
                else:
                    add("MySQL account(s) with empty password", "high", detail)
                    parts.append("empty password(s)")
            else:
                add("MySQL: no empty passwords found", "info", f"mysql-empty-password: {out}")

        # mysql-enum: user enumeration via timing
        out = outputs.get(ENUM)
        if out is not None:
            valid_users = []
            for line in out.splitlines():
                line = line.strip()
                if "valid credentials" in line.lower():
                    # Lines like "root:<empty> - Valid credentials"
                    valid_users.append(line)
            if valid_users:
                detail = "mysql-enum: user enumeration via timing attack found valid accounts:\n"
                detail += "\n".join(f"  {u}" for u in valid_users)
                add("MySQL user enumeration: valid accounts found", "medium", detail)
                parts.append(f"{len(valid_users)} valid user(s)")
            else:
                # Script ran but found nothing exploitable
                add("MySQL user enumeration: no valid accounts found", "info",
                    f"mysql-enum:\n{out}")

        # mysql-vuln-cve2012-2122: authentication bypass
        out = outputs.get(VULN_CVE)
        if out is not None:
            if "vulnerable" in out.lower() and "not vulnerable" not in out.lower():
                add("MySQL authentication bypass (CVE-2012-2122)", "critical",
                    f"mysql-vuln-cve2012-2122:\n{out}\n"
                    "MariaDB/MySQL versions up to 5.1.61, 5.2.11, 5.3.5, 5.5.22 are vulnerable. "
                    "On affected servers, there is a 1-in-256 chance that any password is accepted "
                    "on each connection attempt.")
                parts.append("CVE-2012-2122 VULNERABLE")
            elif "not vulnerable" in out.lower():
                parts.append("CVE-2012-2122: not vulnerable")
            else:
                add("CVE-2012-2122 check inconclusive", "info",
                    f"mysql-vuln-cve2012-2122: {out}")

        if not findings:
            return ParseResult("empty", "No MySQL results: the scripts didn't run or gave no answer. "
                               "Check the raw output.", findings)

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = MysqlModule()
