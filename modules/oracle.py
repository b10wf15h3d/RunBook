"""Oracle TNS: Nmap's Oracle scripts against one database service.

Offered the services Nmap identified as oracle-tns (usually TCP 1521), and any open 1521 Nmap only
named from the port table (accepts_guessed). The scripts are prefixed with "+" so they run on the
identified port whatever its number.

Checks:
- oracle-tns-version reads the TNS listener's version banner (read-only, safe).
- oracle-sid-brute guesses common Oracle SIDs, so it's off by default: it's active guessing and a
  misconfigured listener can log the attempts.

Findings:
- A reachable TNS listener is reported as unrated for the tester to assess (the listener is exposed;
  whether that's a problem depends on the engagement and on what authentication it enforces).
- The version banner and any SIDs found are reported with their detail.

Not captured from a real run: Oracle couldn't be stood up where RunBook was developed. The parser
follows oracle-tns-version's and oracle-sid-brute's documented NSE output; check the first job's
results against the raw oracle.txt.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args

TNS_VERSION = "oracle-tns-version"
SID_BRUTE = "oracle-sid-brute"


class OracleModule(Module):
    id = "oracle"
    name = "Oracle TNS"
    description = "Nmap's Oracle scripts: TNS listener version, and optional SID guessing."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("oracle-tns",)
    service_label = "Oracle"
    service_ports = (1521,)
    accepts_guessed = True
    family = "databases"
    order = 58
    expected_flags = ("-sT", "-sV", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("safe", "Safe: version banner only"),
                Choice("sids", "Version and SID guessing (active)"),
            ], default="safe",
               help="SID guessing tries common Oracle SIDs. It's active guessing, so leave it off unless the "
                    "engagement allows it."),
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
            raise ValueError("The Oracle module needs a host:port service target")
        scripts = [TNS_VERSION] + ([SID_BRUTE] if opts["checks"] == "sids" else [])
        joined = ",".join("+" + s for s in scripts)
        return ["nmap", "-sT", "-sV", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                "--script", joined, "-oX", "oracle.xml", "-oN", "oracle.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "oracle.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"oracle.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("oracle.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("oracle.xml is incomplete (the scan did not finish)")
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

        svc = port.find("service")
        product = (svc.get("product", "") + " " + svc.get("version", "")).strip() if svc is not None else ""
        outputs = {s.get("id"): (s.get("output") or "").strip() for s in port.findall("script")}
        findings: list[FindingData] = []
        parts: list[str] = []

        def add(title: str, severity: str, detail: str) -> None:
            findings.append(FindingData(title, severity, target, detail, "oracle.txt"))

        version_out = outputs.get(TNS_VERSION)
        version = ""
        if version_out:
            for line in version_out.splitlines():
                low = line.strip().lower()
                if low.startswith("version:"):
                    version = line.split(":", 1)[1].strip()
                    break
        label = version or product
        add("Oracle TNS listener exposed" + (f" ({label[:40]})" if label else ""), "unrated",
            "An Oracle TNS listener answered on this port. Confirm whether it enforces authentication and "
            "whether the listener and SIDs should be reachable from here.\n\n"
            + (f"oracle-tns-version:\n{version_out}" if version_out else "No version banner was returned."))
        parts.append(f"TNS listener{f' v{version}' if version else ''}")

        sid_out = outputs.get(SID_BRUTE)
        if sid_out:
            sids = [line.strip() for line in sid_out.splitlines() if line.strip() and ":" not in line]
            if sids:
                add(f"Oracle SIDs found: {len(sids)}", "unrated",
                    f"oracle-sid-brute:\n{sid_out}\n\nKnown SIDs let an attacker target authentication.")
                parts.append(f"{len(sids)} SID(s)")

        return ParseResult("ok", "; ".join(parts), findings)


module = OracleModule()
