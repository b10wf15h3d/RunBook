"""NetExec (nxc): WinRM null-session check and service detection.

Offered the services Nmap identified as winrm or wsman (usually TCP 5985 for HTTP, 5986 for
HTTPS). NetExec's winrm module checks whether the WinRM service responds and whether
null-session authentication is accepted.

Findings:
- WinRM service responding is reported as info.
- Null/guest session access is flagged as unrated.
- Administrative access via null session is flagged as high.
"""
from __future__ import annotations

import re
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules import _netexec
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult, strip_ansi


class NetexecWinrmModule(Module):
    id = "netexec_winrm"
    name = "NetExec WinRM"
    description = "WinRM null-session check and service detection via netexec."
    binary = "nxc"
    apt_package = "netexec"
    target_type = "service"
    group = "infra"
    service_names = ("winrm", "wsman", "wsmans")
    service_label = "WinRM"
    family = "management"
    order = 52
    stdout_file = "nxc-winrm.out"
    ok_exit_codes = (0, 1)
    expected_flags = ("winrm", "-u", "-p", "--port", "--check-proto", "--http-timeout")

    def options(self) -> list[Option]:
        return [
            Option("timeout", "Connection timeout", [
                Choice("10", "10 seconds"),
                Choice("30", "30 seconds"),
                Choice("60", "60 seconds"),
            ], default="10"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The NetExec WinRM module needs a host:port service target")

        # nxc winrm has no --ssl flag, and -p is the password, not the port: the old command
        # ("--ssl", "-p <port>") failed on 5986 and silently ignored the port elsewhere.
        # --port sets the port and --check-proto picks HTTP or HTTPS.
        https = t.port == 5986 or ctx.service_tls
        cmd = ["nxc", "winrm", t.host, "--port", str(t.port),
               "--check-proto", "https" if https else "http",
               "-u", "", "-p", "", "--http-timeout", opts["timeout"]]
        return cmd

    def environment(self, folder: Path) -> dict[str, str]:
        return _netexec.environment(folder)

    def tidy(self, folder: Path) -> None:
        _netexec.tidy(folder)

    def version_command(self) -> list[str]:
        return ["nxc", "--version"]

    def help_command(self) -> list[str]:
        return ["nxc", "winrm", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        out_path = folder / self.stdout_file
        if not out_path.exists():
            raise ParseError("nxc WinRM output file not found")

        raw = strip_ansi(out_path.read_text(errors="replace"))
        lines = [ln.strip() for ln in raw.splitlines() if _netexec.about_host(ln.strip())]
        if not lines:
            return ParseResult("empty", "NetExec reported nothing about this service: it may not have answered. "
                               "Check the raw output.")

        findings: list[FindingData] = []
        banner_info: dict[str, str] = {}

        for line in lines:
            # --- Banner / OS info ---
            if "[*]" in line and not banner_info:
                for m in re.finditer(r"\((\w+):([^)]*)\)", line):
                    banner_info[m.group(1).lower()] = m.group(2)

            # --- Administrative access ---
            if "[+]" in line and ("Pwn3d" in line or "(Pwn3d!)" in line):
                findings.append(FindingData(
                    title="Administrative access via WinRM null session",
                    severity="high",
                    target=target,
                    detail=line,
                    raw_file=self.stdout_file,
                ))
            # --- Null session accepted ---
            elif "[+]" in line:
                findings.append(FindingData(
                    title="WinRM null session authentication accepted",
                    severity="unrated",
                    target=target,
                    detail=line,
                    raw_file=self.stdout_file,
                ))

            # --- Connection errors ---
            if "[-]" in line and ("timeout" in line.lower() or "error" in line.lower()):
                # Authentication failed or connection error — still informative
                pass

        # Banner info finding
        if banner_info:
            parts_list = []
            if "name" in banner_info:
                parts_list.append(f"Hostname: {banner_info['name']}")
            if "domain" in banner_info:
                parts_list.append(f"Domain: {banner_info['domain']}")
            if parts_list:
                findings.append(FindingData(
                    title="WinRM service information",
                    severity="info",
                    target=target,
                    detail="; ".join(parts_list),
                    raw_file=self.stdout_file,
                ))

        # If WinRM responded at all, that's worth noting
        if any("[*]" in line for line in lines) and not findings:
            findings.append(FindingData(
                title="WinRM service detected",
                severity="info",
                target=target,
                detail="The WinRM service is responding. Authentication with null "
                       "credentials was rejected (expected behaviour).",
                raw_file=self.stdout_file,
            ))

        n_findings = len(findings)
        summary = f"NetExec WinRM: {n_findings} finding{'s' if n_findings != 1 else ''}"
        return ParseResult("ok" if findings else "empty", summary, findings)


module = NetexecWinrmModule()
