"""LDAP: Nmap's LDAP scripts against one directory service: root DSE enumeration and
anonymous search.

Offered the services Nmap identified as ldap, ldapssl, or globalcatldap (usually TCP 389,
636, or 3268/3269). The scripts are prefixed with "+" so they run on the identified port
whatever its number.

Findings:
- ldap-rootdse retrieves the Root DSE (unauthenticated), which reveals the directory's
  naming contexts, supported SASL mechanisms, schema, and often the domain's functional level.
- ldap-search performs an anonymous base-scope search and reports whether anonymous binds
  are allowed.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

LDAP_ROOTDSE = "ldap-rootdse"
LDAP_SEARCH = "ldap-search"

CHECK_SCRIPTS = {
    "all":     [LDAP_ROOTDSE, LDAP_SEARCH],
    "safe":    [LDAP_ROOTDSE],
    "minimal": [LDAP_ROOTDSE],
}


class LdapModule(Module):
    id = "ldap"
    name = "LDAP"
    description = "Nmap's LDAP scripts: Root DSE enumeration and anonymous search."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("ldap", "ldapssl", "globalcatldap", "globalcatldapssl")
    service_label = "LDAP"
    family = "directory"
    order = 80
    expected_flags = ("-sT", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "Full: Root DSE and anonymous search"),
                Choice("safe", "Safe: Root DSE only"),
                Choice("minimal", "Minimal: Root DSE only"),
            ], default="all", production_default="safe",
               help="The anonymous search attempts a base-scope LDAP search without credentials. "
                    "'Safe' skips it on production targets to avoid triggering audit alerts."),
            Option("timing", "Timing", [
                Choice("T2", "Polite (-T2)"),
                Choice("T3", "Normal (-T3)"),
            ], default="T3", production_default="T2"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The LDAP module needs a host:port service target")
        scripts = ",".join("+" + s for s in CHECK_SCRIPTS[opts["checks"]])
        return ["nmap", "-sT", "-Pn", f"-{opts['timing']}", "-p", str(t.port), "--script", scripts,
                "-oX", "ldap.xml", "-oN", "ldap.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "ldap.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"ldap.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("ldap.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("ldap.xml is incomplete (the scan did not finish)")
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
            findings.append(FindingData(title, severity, target, detail, "ldap.txt"))

        # ldap-rootdse
        out = outputs.get(LDAP_ROOTDSE)
        if out is not None:
            info = {}
            naming_contexts: list[str] = []
            for line in out.splitlines():
                line = line.strip()
                if ":" in line:
                    key, _, value = line.partition(":")
                    key = key.strip().lower()
                    value = value.strip()
                    if "namingcontext" in key or "defaultnamingcontext" in key:
                        naming_contexts.append(value)
                    elif "domainfunctionality" in key:
                        info["domainFunctionality"] = value
                    elif "forestfunctionality" in key:
                        info["forestFunctionality"] = value
                    elif "domainfunctionalitylevel" in key:
                        info["domainFunctionalityLevel"] = value
                    elif "servername" in key:
                        info["serverName"] = value
                    elif "ldapservicename" in key:
                        info["ldapServiceName"] = value
                    elif "dnshostname" in key:
                        info["dnsHostName"] = value

            # Build a summary finding
            detail_parts = []
            if naming_contexts:
                detail_parts.append("Naming contexts:\n" +
                                   "\n".join(f"  • {nc}" for nc in naming_contexts))
            for k, v in info.items():
                detail_parts.append(f"{k}: {v}")

            domain = ""
            if naming_contexts:
                # Extract domain from first DC= naming context
                for nc in naming_contexts:
                    dc_parts = re.findall(r"DC=([^,]+)", nc, re.I)
                    if dc_parts:
                        domain = ".".join(dc_parts)
                        break

            title = f"LDAP Root DSE: {domain}" if domain else "LDAP Root DSE enumerated"
            add(title, "info",
                f"ldap-rootdse:\n{out}\n\n" + "\n".join(detail_parts) if detail_parts else
                f"ldap-rootdse:\n{out}")
            if domain:
                parts.append(f"domain: {domain}")
            parts.append("Root DSE enumerated")

            # Check for LDAP signing
            if "supportedcontrol" in out.lower():
                # This is informational
                pass

        # ldap-search
        out = outputs.get(LDAP_SEARCH)
        if out is not None:
            lower = out.lower()
            if "operations error" in lower or "authentication required" in lower:
                add("LDAP: anonymous bind rejected", "info",
                    f"ldap-search: {out}\n"
                    "The LDAP server rejected an anonymous search. Authentication is required.")
                parts.append("anonymous bind rejected")
            elif "result" in lower or "dn:" in lower:
                # Count the number of entries returned
                entries = out.count("dn:")
                if entries > 0:
                    add(f"LDAP: anonymous bind allowed ({entries} entries)", "unrated",
                        f"ldap-search:\n{out[:3000]}\n\n"
                        f"The LDAP server allows anonymous binds. {entries} entries were "
                        "returned. Anonymous access to a directory service may expose "
                        "user accounts, groups, and organisational structure.")
                    parts.append(f"ANONYMOUS BIND — {entries} entries")
                else:
                    add("LDAP: anonymous bind allowed (no entries)", "info",
                        f"ldap-search:\n{out}\n"
                        "The server allows anonymous binds but returned no entries.")
                    parts.append("anonymous bind (empty)")
            else:
                add("LDAP search result", "info", f"ldap-search:\n{out}")

        if not findings:
            return ParseResult("empty", "No LDAP results: the scripts didn't run or gave no answer. "
                               "Check the raw output.", findings)

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = LdapModule()
