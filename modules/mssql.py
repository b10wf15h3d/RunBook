"""MSSQL: Nmap's MS SQL Server scripts against one database service: server info,
NTLM information, empty-password check, and DAC (Dedicated Admin Connection) detection.

Offered the services Nmap identified as ms-sql-s (TCP 1433) or ms-sql-m (UDP 1434, the
SQL Browser service). The scripts are prefixed with "+" so they run on the identified port
whatever its number.

SQL Browser lists the server's instances, and the ports of any that aren't on 1433. It isn't a
database itself, so RunBook asks it for that list with its own small script, in a UDP scan
(tools/nse/runbook-sql-browser.nse: Nmap's ms-sql-info prints nothing when only this port is
scanned). To test an instance, scan its port with Nmap first.

Findings:
- ms-sql-info reports the SQL Server version, instance name, TCP/named-pipe endpoints.
- ms-sql-ntlm-info extracts NTLM information (domain, server name) from the TDS handshake.
- ms-sql-empty-password checks for sa and other accounts with blank passwords.
- ms-sql-dac detects the Dedicated Admin Connection port (a secondary management channel).
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args, udp_blocked, udp_scan_command

SQL_BROWSER = "ms-sql-m"       # Nmap's name for the SQL Browser service
INSTANCES = "runbook-sql-browser"
INSTANCES_SCRIPT = Path(__file__).resolve().parent.parent / "tools" / "nse" / f"{INSTANCES}.nse"
SQL_INFO = "ms-sql-info"
SQL_NTLM = "ms-sql-ntlm-info"
SQL_EMPTY = "ms-sql-empty-password"
SQL_DAC = "ms-sql-dac"

CHECK_SCRIPTS = {
    "all":     [SQL_INFO, SQL_NTLM, SQL_EMPTY, SQL_DAC],
    "safe":    [SQL_INFO, SQL_NTLM, SQL_DAC],
    "minimal": [SQL_INFO, SQL_NTLM],
}


class MssqlModule(Module):
    id = "mssql"
    name = "MSSQL"
    description = "Nmap's MSSQL scripts: server info, NTLM info, empty passwords, and DAC detection."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("ms-sql-s", SQL_BROWSER)
    protocols = ("tcp", "udp")
    service_label = "MSSQL"
    family = "databases"
    order = 55
    expected_flags = ("-sT", "-sU", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "Full: info, NTLM, empty passwords, and DAC"),
                Choice("safe", "Safe: info, NTLM, and DAC (no login attempts)"),
                Choice("minimal", "Minimal: info and NTLM only"),
            ], default="safe",
               help="The empty-password check attempts to log in with blank passwords. "
                    "'Safe' skips it to avoid lockouts."),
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
            raise ValueError("The MSSQL module needs a host:port service target")
        if ctx.service_name.lower() == SQL_BROWSER:
            blocked = udp_blocked()
            if blocked:
                raise ValueError(blocked[0])
            return udp_scan_command() + ["-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port), "--script",
                                         str(INSTANCES_SCRIPT), "-oX", "mssql.xml", "-oN", "mssql.txt", t.host]
        scripts = ",".join("+" + s for s in CHECK_SCRIPTS[opts["checks"]])
        return ["nmap", "-sT", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port), "--script", scripts,
                "-oX", "mssql.xml", "-oN", "mssql.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "mssql.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"mssql.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("mssql.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("mssql.xml is incomplete (the scan did not finish)")
        try:
            port_number = parse_target(target).port
        except ScopeError:
            port_number = None
        port = next((p for p in root.iter("port") if p.get("portid") == str(port_number)), None)
        if port is None:
            # ms-sql-info sometimes reports as a host script rather than a port script
            host_scripts = {s.get("id"): (s.get("output") or "").strip()
                           for h in root.iter("host") for s in h.findall("hostscript/script")}
            if host_scripts:
                return self._parse_host_scripts(host_scripts, target)
            return ParseResult("empty", f"Nmap didn't report port {port_number}: nothing was tested. "
                               "Check the raw output.")
        state = port.find("state")
        if port.get("protocol") == "udp":
            return self._parse_browser(port, target)
        if state is None or state.get("state") != "open":
            how = f"{state.get('state')} ({state.get('reason')})" if state is not None else "not open"
            return ParseResult("empty", f"Port {port_number} is {how}: nothing was tested.")

        outputs = {s.get("id"): (s.get("output") or "").strip() for s in port.findall("script")}
        # Also check host-level scripts (ms-sql-info often reports there)
        for h in root.iter("host"):
            for s in h.findall("hostscript/script"):
                sid = s.get("id")
                if sid and sid not in outputs:
                    outputs[sid] = (s.get("output") or "").strip()

        return self._parse_outputs(outputs, target)

    @staticmethod
    def _parse_browser(port, target: str) -> ParseResult:
        """The instances SQL Browser listed. A silent UDP port may be open, so its answer decides, not the state."""
        out = next(((s.get("output") or "").strip() for s in port.findall("script") if s.get("id") == INSTANCES), "")
        if not out or out.startswith(("no reply", "unexpected reply")):
            return ParseResult("empty", f"SQL Browser didn't answer ({out or 'the script printed nothing'}), so nothing "
                               "was listed. Check the raw output.")
        findings, names = [], []
        for line in out.splitlines():
            fields = line.removeprefix("instance: ").split(";")
            info = dict(zip(fields[::2], fields[1::2]))
            if "InstanceName" not in info:
                continue
            name = f"{info.get('ServerName', '?')}\\{info['InstanceName']}"
            where = f"port {info['tcp']}" if info.get("tcp") else "no TCP port"
            names.append(f"{info['InstanceName']} ({where})")
            findings.append(FindingData(
                f"MSSQL instance: {name}, {where}", "info", target,
                "\n".join(f"{k}: {v}" for k, v in info.items())
                + (f"\n\nTo test this instance, scan port {info['tcp']} with Nmap." if info.get("tcp") else ""), "mssql.txt"))
        return ParseResult("ok", f"SQL Browser lists {len(names)} instance(s)" + (f": {', '.join(names)}" if names else ""),
                           findings)

    def _parse_host_scripts(self, outputs: dict[str, str], target: str) -> ParseResult:
        return self._parse_outputs(outputs, target)

    def _parse_outputs(self, outputs: dict[str, str], target: str) -> ParseResult:
        findings: list[FindingData] = []
        parts: list[str] = []

        def add(title: str, severity: str, detail: str) -> None:
            findings.append(FindingData(title, severity, target, detail, "mssql.txt"))

        # ms-sql-info
        out = outputs.get(SQL_INFO)
        if out is not None:
            version = ""
            instance = ""
            for line in out.splitlines():
                line = line.strip()
                lower = line.lower()
                if "version" in lower and ":" in line:
                    version = line.split(":", 1)[1].strip()
                if "instance name" in lower and ":" in line:
                    instance = line.split(":", 1)[1].strip()

            title_parts = ["MSSQL server info"]
            if version:
                title_parts.append(version[:60])
            add(": ".join(title_parts), "info", f"ms-sql-info:\n{out}")
            if version:
                parts.append(f"version: {version[:30]}")
            if instance:
                parts.append(f"instance: {instance}")

        # ms-sql-ntlm-info
        out = outputs.get(SQL_NTLM)
        if out is not None:
            info_items = {}
            for line in out.splitlines():
                line = line.strip()
                if ":" in line:
                    key, _, value = line.partition(":")
                    info_items[key.strip()] = value.strip()
            if info_items:
                detail_lines = [f"  {k}: {v}" for k, v in info_items.items()]
                domain = info_items.get("Target_Name") or info_items.get("DNS_Domain_Name", "")
                title = f"MSSQL NTLM info: {domain}" if domain else "MSSQL NTLM information disclosed"
                add(title, "info",
                    "ms-sql-ntlm-info:\n" + "\n".join(detail_lines))
                if domain:
                    parts.append(f"domain: {domain}")

        # ms-sql-empty-password
        out = outputs.get(SQL_EMPTY)
        if out is not None:
            lower = out.lower()
            if "login success" in lower or "can be accessed" in lower:
                # Extract account names
                accounts = []
                for line in out.splitlines():
                    if "success" in line.lower() or "access" in line.lower():
                        accounts.append(line.strip())
                add("MSSQL empty password login", "critical",
                    f"ms-sql-empty-password: {out}\n"
                    "One or more SQL Server accounts have blank passwords. "
                    "This allows unauthenticated database access.")
                parts.append("EMPTY PASSWORD LOGIN")
            elif "failed" in lower or "denied" in lower:
                parts.append("empty password: not vulnerable")

        # ms-sql-dac
        out = outputs.get(SQL_DAC)
        if out is not None:
            if "dac port" in out.lower() or "admin" in out.lower():
                add("MSSQL Dedicated Admin Connection detected", "info",
                    f"ms-sql-dac: {out}\n"
                    "The SQL Server's Dedicated Admin Connection (DAC) port was detected. "
                    "DAC provides a secondary management channel.")
                parts.append("DAC detected")

        if not findings:
            return ParseResult("empty", "No MSSQL results: the scripts didn't run or gave no answer. "
                               "Check the raw output.", findings)

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = MssqlModule()
