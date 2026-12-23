"""PostgreSQL: Nmap scripts against one database service: banner grabbing for version
detection, and TLS inspection (ssl-cert, ssl-enum-ciphers).

Offered for services Nmap identified as postgresql. The scripts are prefixed with "+" so
they run on the identified port whatever its number (not only 5432).

Nmap has no dedicated PostgreSQL enumeration scripts beyond pgsql-brute (password
guessing), which is too intrusive for most assessments. Instead we focus on:
- Banner/version detection to identify the PostgreSQL version for known-CVE lookup.
- TLS certificate details if SSL is configured (common in production PostgreSQL).
- TLS cipher enumeration to flag weak cipher suites.

Findings:
- Banner information with version details is reported as info.
- Self-signed or expiring TLS certificates are flagged as unrated.
- Weak TLS cipher suites are flagged as medium.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

BANNER = "banner"
SSL_CERT = "ssl-cert"
SSL_CIPHERS = "ssl-enum-ciphers"

CHECK_SCRIPTS = {
    "all":  [BANNER, SSL_CERT, SSL_CIPHERS],
    "safe": [BANNER, SSL_CERT],
    "banner": [BANNER],
}


class PostgresqlModule(Module):
    id = "postgresql"
    name = "PostgreSQL"
    description = "Nmap scripts: banner/version detection and TLS certificate/cipher inspection."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("postgresql",)
    service_label = "PostgreSQL"
    family = "databases"
    order = 62
    expected_flags = ("-sT", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "Full: banner, TLS certificate and cipher enumeration"),
                Choice("safe", "Safe: banner and TLS certificate only"),
                Choice("banner", "Minimal: banner/version detection only"),
            ], default="all", production_default="safe",
               help="ssl-enum-ciphers makes many TLS connections to enumerate every supported "
                    "cipher suite, which may generate noise. 'Safe' skips cipher enumeration."),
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
            raise ValueError("The PostgreSQL module needs a host:port service target")
        scripts = ",".join("+" + s for s in CHECK_SCRIPTS[opts["checks"]])
        return ["nmap", "-sT", "-Pn", f"-{opts['timing']}", "-p", str(t.port), "--script", scripts,
                "-oX", "postgresql.xml", "-oN", "postgresql.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "postgresql.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"postgresql.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("postgresql.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("postgresql.xml is incomplete (the scan did not finish)")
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
            findings.append(FindingData(title, severity, target, detail, "postgresql.txt"))

        # Banner: version detection
        out = outputs.get(BANNER)
        if out is not None:
            # Try to extract version from the banner
            # PostgreSQL banners are typically not verbose, but service detection (-sV) helps
            add(f"PostgreSQL banner", "info", f"banner:\n{out}")
            # Try to get a version string from the banner
            version_match = re.search(r"PostgreSQL\s+([\d.]+)", out, re.IGNORECASE)
            if version_match:
                parts.append(f"version {version_match.group(1)}")
            else:
                parts.append("banner collected")

        # Also check service version from Nmap's service detection
        svc = port.find("service")
        if svc is not None:
            product = svc.get("product", "")
            version = svc.get("version", "")
            if product and not any("version" in p for p in parts):
                ver_str = f"{product} {version}".strip() if version else product
                add(f"PostgreSQL service: {ver_str}", "info",
                    f"Service detection: {ver_str}\n"
                    f"Extra info: {svc.get('extrainfo', 'none')}")
                if version:
                    parts.append(f"version {version}")

        # ssl-cert: TLS certificate details
        out = outputs.get(SSL_CERT)
        if out is not None:
            detail = f"ssl-cert:\n{out}"
            issues = []

            # Check for self-signed certificate
            if "self-signed" in out.lower() or "self signed" in out.lower():
                issues.append("self-signed")

            # Check for expired certificate
            if "not valid after" in out.lower():
                # Try to find expiry info
                for line in out.splitlines():
                    if "not valid after" in line.lower():
                        issues.append(f"expiry: {line.strip()}")
                        break

            # Extract subject/issuer for the title
            subject = ""
            for line in out.splitlines():
                line = line.strip()
                if line.lower().startswith("subject:"):
                    subject = line.split(":", 1)[1].strip()[:80]
                    break

            if issues:
                severity = "unrated"
                title = f"PostgreSQL TLS certificate: {', '.join(issues)}"
                add(title, severity, detail +
                    "\nReview whether the TLS configuration meets your security requirements.")
                parts.append(f"TLS: {', '.join(issues)}")
            else:
                title = f"PostgreSQL TLS certificate{': ' + subject if subject else ''}"
                add(title, "info", detail)
                parts.append("TLS certificate OK")

        # ssl-enum-ciphers: cipher suite enumeration
        out = outputs.get(SSL_CIPHERS)
        if out is not None:
            detail = f"ssl-enum-ciphers:\n{out}"

            # Check for weak protocols or ciphers
            weak_protos = []
            least_strength = None
            for line in out.splitlines():
                line = line.strip()
                if line.startswith("TLSv1.0") or line.startswith("SSLv"):
                    weak_protos.append(line.split()[0] if line.split() else line)
                if "least strength:" in line.lower():
                    strength = line.split(":")[-1].strip()
                    least_strength = strength

            if weak_protos:
                add(f"PostgreSQL: weak TLS protocols ({', '.join(weak_protos)})", "medium",
                    detail + f"\nWeak protocol(s) supported: {', '.join(weak_protos)}. "
                    "Consider disabling SSLv3, TLSv1.0 and TLSv1.1.")
                parts.append(f"weak TLS: {', '.join(weak_protos)}")
            elif least_strength and least_strength.upper() in ("A", "B", "C"):
                grade = least_strength.upper()
                if grade in ("B", "C"):
                    add(f"PostgreSQL TLS cipher strength: {grade}", "medium",
                        detail + f"\nLeast cipher strength is grade {grade}. "
                        "Consider removing weak cipher suites.")
                    parts.append(f"cipher strength: {grade}")
                else:
                    add(f"PostgreSQL TLS ciphers: grade {grade}", "info", detail)
                    parts.append(f"ciphers: grade {grade}")
            else:
                add("PostgreSQL TLS ciphers enumerated", "info", detail)
                parts.append("ciphers enumerated")

        if not findings:
            return ParseResult("empty", "No PostgreSQL results: the scripts didn't run or gave no "
                               "answer. Check the raw output.", findings)

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = PostgresqlModule()
