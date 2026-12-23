"""NetExec FTP: anonymous login check via netexec (nxc ftp).

Offered the services Nmap identified as ftp or ftps. NetExec checks FTP anonymous login
by attempting a connection with empty credentials. This complements the Nmap-based FTP
module with a faster, lighter check.

nxc outputs coloured text to stdout. A successful anonymous login shows [+] with the
credentials, while a failed attempt shows [-].

Findings:
- Anonymous FTP login allowed is flagged as unrated.
- FTP banner information is reported as info.
"""
from __future__ import annotations

import re
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def _strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from nxc's coloured output."""
    return ANSI_RE.sub("", text)


class NetexecFtpModule(Module):
    id = "netexec-ftp"
    name = "NetExec FTP"
    description = "FTP anonymous login check via netexec."
    binary = "nxc"
    apt_package = "netexec"
    target_type = "service"
    group = "infra"
    service_names = ("ftp", "ftps")
    service_label = "FTP"
    family = "files"
    order = 54
    stdout_file = "nxc-ftp.out"
    ok_exit_codes = (0, 1)
    expected_flags = ("ftp", "-u", "-p", "--timeout")

    def options(self) -> list[Option]:
        return [
            Option("timeout", "Timeout", [
                Choice("10", "10 seconds (default)"),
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
            raise ValueError("The NetExec FTP module needs a host:port service target")

        cmd = ["nxc", "ftp", t.host, "-u", "", "-p", ""]

        # If the port isn't standard 21, pass it explicitly.
        if t.port != 21:
            cmd += ["--port", str(t.port)]

        cmd += ["--timeout", opts["timeout"]]
        return cmd

    def parse(self, folder: Path, target: str, opts: dict[str, str],
              ctx: Context) -> ParseResult:
        out_path = folder / self.stdout_file
        if not out_path.exists():
            raise ParseError("nxc FTP output file not found")

        raw = _strip_ansi(out_path.read_text(errors="replace"))
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        if not lines:
            raise ParseError("nxc FTP produced no output")

        findings: list[FindingData] = []
        anon_found = False
        banner_info: str | None = None

        for line in lines:
            # Banner line: [*] Banner: 220 (vsFTPd 3.0.3)
            banner_match = re.search(r"\[\*\].*?(?:Banner|banner):\s*(.+)", line)
            if banner_match:
                banner_info = banner_match.group(1).strip()

            # Successful anonymous login: [+] with credentials shown
            if "[+]" in line:
                # nxc shows [+] TARGET:PORT  'user':'pass'  or similar on success
                anon_found = True
                detail = re.sub(r"^.*?\]\s*", "", line).strip()
                findings.append(FindingData(
                    title="Anonymous FTP login allowed",
                    severity="unrated",
                    target=target,
                    detail=f"nxc ftp: Anonymous login succeeded. {detail}",
                    raw_file=self.stdout_file,
                ))

            # Failed login: [-]
            if "[-]" in line and "authentication failed" in line.lower():
                detail = re.sub(r"^.*?\]\s*", "", line).strip()
                findings.append(FindingData(
                    title="Anonymous FTP login denied",
                    severity="info",
                    target=target,
                    detail=f"nxc ftp: {detail}",
                    raw_file=self.stdout_file,
                ))

        # Banner as info finding.
        if banner_info:
            findings.append(FindingData(
                title=f"FTP banner: {banner_info[:100]}",
                severity="info",
                target=target,
                detail=f"FTP service banner: {banner_info}",
                raw_file=self.stdout_file,
            ))

        if not findings:
            return ParseResult("empty", "nxc FTP produced no recognisable results. "
                               "Check the raw output.", findings)

        summary = "Anonymous FTP login allowed" if anon_found else "Anonymous FTP login denied"
        return ParseResult("success", summary, findings)


module = NetexecFtpModule()
