"""FTP: Nmap's FTP scripts against one file-sharing service: anonymous login (ftp-anon),
banner grabbing (banner), bounce attack (ftp-bounce), and known vulnerabilities (ftp-vuln-cve2010-4221,
ftp-vsftpd-backdoor, ftp-proftpd-backdoor, ftp-syst).

Offered the services Nmap identified as ftp or ftps. The scripts are prefixed with "+" so they
run on the identified port whatever its number (their own port rules only cover 21). FTPS services
work because Nmap's scripts try TLS themselves.

Findings:
- Anonymous FTP login is flagged as unrated (significant on external infrastructure tests).
- Known FTP backdoors and vulnerabilities are reported with their severity.
- Banner and SYST information is reported as info.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args

ANON = "ftp-anon"
BOUNCE = "ftp-bounce"
SYST = "ftp-syst"
VSFTPD = "ftp-vsftpd-backdoor"
PROFTPD = "ftp-proftpd-backdoor"
VULN_CVE = "ftp-vuln-cve2010-4221"
BANNER = "banner"

# Scripts run on every check level
EXPLOIT_SCRIPTS = [VSFTPD, PROFTPD]   # they run a command on a backdoored server: asked for separately
CHECK_SCRIPTS = {
    "all":   [ANON, BOUNCE, SYST, VULN_CVE],
    "safe":  [ANON, SYST],
    "anon":  [ANON],
}


class FtpModule(Module):
    id = "ftp"
    name = "FTP"
    description = "Nmap's FTP scripts: anonymous login, banner, bounce, and known vulnerabilities."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("ftp", "ftps")
    service_label = "FTP"
    family = "files"
    order = 55
    expected_flags = ("-sT", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "Full: anonymous login, bounce, SYST and a known CVE"),
                Choice("safe", "Safe: anonymous login and SYST only"),
                Choice("anon", "Minimal: anonymous login only"),
            ], default="safe",
               help="The 'full' set adds the bounce check and CVE-2010-4221, which Nmap classes as intrusive. "
                    "'Safe' avoids scripts that may trigger IDS alerts."),
            Option("exploit", "Backdoor checks", [
                Choice("off", "Off"),
                Choice("on", "On: tries to exploit the vsftpd and ProFTPD backdoors"),
            ], default="off",
               help="These don't only detect. Against a backdoored server they open the backdoor and run a "
                    "command on it. Turn on only if the client has agreed to exploitation."),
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
            raise ValueError("The FTP module needs a host:port service target")
        wanted = CHECK_SCRIPTS[opts["checks"]] + (EXPLOIT_SCRIPTS if opts.get("exploit") == "on" else [])
        scripts = ",".join("+" + s for s in wanted)
        return ["nmap", "-sT", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port), "--script", scripts,
                "-oX", "ftp.xml", "-oN", "ftp.txt", t.host]

    def confirmation(self, opts: dict[str, str]) -> str:
        if opts.get("exploit") != "on":
            return ""
        return ("The backdoor checks try to exploit the server: if it is backdoored, they run a command on it. "
                "Has the client agreed to this?")

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "ftp.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"ftp.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("ftp.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("ftp.xml is incomplete (the scan did not finish)")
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
            findings.append(FindingData(title, severity, target, detail, "ftp.txt"))

        # Anonymous login
        out = outputs.get(ANON)
        if out is not None:
            if "anonymous ftp login allowed" in out.lower():
                # Extract directory listing if present
                lines = out.splitlines()
                listing = "\n".join(lines[1:]).strip() if len(lines) > 1 else ""
                detail = "ftp-anon: Anonymous FTP login is allowed."
                if listing:
                    detail += f"\nDirectory listing:\n{listing}"
                add("Anonymous FTP login allowed", "unrated", detail)
                parts.append("anonymous login allowed")
            elif "login ok but no directory listing" in out.lower():
                add("Anonymous FTP login allowed (no directory listing)", "unrated",
                    f"ftp-anon: {out}")
                parts.append("anonymous login (no listing)")
            else:
                add("Anonymous FTP login not allowed", "info", f"ftp-anon: {out}")
                parts.append("anonymous login denied")

        # SYST
        out = outputs.get(SYST)
        if out is not None:
            add(f"FTP SYST: {out.splitlines()[0][:100]}", "info", f"ftp-syst:\n{out}")

        # Bounce attack
        out = outputs.get(BOUNCE)
        if out is not None:
            if "bounce working" in out.lower():
                add("FTP bounce attack possible", "unrated",
                    f"ftp-bounce: {out}\nThe FTP server can be used to relay connections to other hosts.")
                parts.append("bounce attack possible")
            elif "doesn't allow" in out.lower() or "not vulnerable" in out.lower():
                add("FTP bounce attack not possible", "info", f"ftp-bounce: {out}")
                parts.append("no bounce")
            else:
                add("FTP bounce check inconclusive", "info", f"ftp-bounce: {out}")

        # vsftpd backdoor
        out = outputs.get(VSFTPD)
        if out is not None:
            if "vulnerable" in out.lower() and "not vulnerable" not in out.lower():
                add("vsftpd 2.3.4 backdoor (CVE-2011-2523)", "critical",
                    f"ftp-vsftpd-backdoor: {out}\nThe vsftpd 2.3.4 backdoor is present. "
                    "An attacker can get a root shell by sending a username containing ':)'.")
                parts.append("vsftpd backdoor VULNERABLE")
            elif "not vulnerable" in out.lower():
                parts.append("vsftpd backdoor: not vulnerable")

        # ProFTPD 1.3.3c backdoor. On a hit the script prints "This installation has been
        # backdoored." (with the command output), not the word "vulnerable" — so the old
        # "vulnerable" check recorded nothing on a confirmed backdoor. The CVE is CVE-2010-20103.
        out = outputs.get(PROFTPD)
        if out is not None:
            if "backdoor" in out.lower():
                add("ProFTPD 1.3.3c backdoor (CVE-2010-20103)", "critical",
                    f"ftp-proftpd-backdoor: {out}\nThe ProFTPD 1.3.3c source backdoor is present: "
                    "sending the HELP ACIDBITCHEZ command opens a root shell. Remote code execution.")
                parts.append("ProFTPD backdoor present")

        # CVE-2010-4221
        out = outputs.get(VULN_CVE)
        if out is not None:
            if "vulnerable" in out.lower() and "not vulnerable" not in out.lower():
                add("ProFTPD stack overflow (CVE-2010-4221)", "high",
                    f"ftp-vuln-cve2010-4221: {out}\nProFTPD 1.3.2rc3 through 1.3.3b is vulnerable "
                    "to a stack-based buffer overflow in the pr_netio_telnet_gets function.")
                parts.append("CVE-2010-4221 VULNERABLE")
            elif "not vulnerable" in out.lower():
                parts.append("CVE-2010-4221: not vulnerable")

        if not findings:
            return ParseResult("empty", "No FTP results: the scripts didn't run or gave no answer. "
                               "Check the raw output.", findings)

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = FtpModule()
