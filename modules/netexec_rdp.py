"""NetExec RDP: screenshot of the RDP login screen without NLA via netexec (nxc rdp).

Offered the services Nmap identified as ms-wbt-server (the standard RDP service name).
When NLA is not required, nxc --nla-screenshot connects to the RDP service and captures
a screenshot of the login screen before authentication. This is useful for identifying
the OS, hostname, and default domain shown on the login prompt.

If NLA is required the connection is refused before a screenshot can be taken and nxc
reports that NLA is enforced — still a useful finding confirming the security posture.

Findings:
- Screenshot captured (NLA not required) is flagged as unrated — the server exposes
  its login screen to unauthenticated users, which leaks OS and domain information.
- NLA required (no screenshot) is reported as info.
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


class NetexecRdpModule(Module):
    id = "netexec-rdp"
    name = "NetExec RDP"
    description = "RDP login-screen screenshot without NLA via netexec."
    binary = "nxc"
    apt_package = "netexec"
    target_type = "service"
    group = "infra"
    service_names = ("ms-wbt-server",)
    service_label = "RDP"
    family = "remote"
    order = 43
    stdout_file = "nxc-rdp.out"
    ok_exit_codes = (0, 1)
    expected_flags = ("rdp", "--nla-screenshot", "--timeout")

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
            raise ValueError("The NetExec RDP module needs a host:port service target")

        cmd = ["nxc", "rdp", t.host]

        # Pass port explicitly if non-standard.
        if t.port != 3389:
            cmd += ["-p", str(t.port)]

        cmd.append("--nla-screenshot")
        cmd += ["--timeout", opts["timeout"]]
        return cmd

    def parse(self, folder: Path, target: str, opts: dict[str, str],
              ctx: Context) -> ParseResult:
        out_path = folder / self.stdout_file
        if not out_path.exists():
            raise ParseError("nxc RDP output file not found")

        raw = _strip_ansi(out_path.read_text(errors="replace"))
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        if not lines:
            raise ParseError("nxc RDP produced no output")

        findings: list[FindingData] = []
        screenshot_taken = False
        nla_required = False

        for line in lines:
            # Screenshot saved — NLA was not required.
            if re.search(r"screenshot|saved|\.png", line, re.I) and "[+]" in line:
                screenshot_taken = True
                detail = re.sub(r"^.*?\]\s*", "", line).strip()
                findings.append(FindingData(
                    title="RDP login screen screenshot captured (NLA not required)",
                    severity="unrated",
                    target=target,
                    detail=f"nxc rdp --nla-screenshot: {detail}\n"
                           "The RDP service does not require Network Level Authentication. "
                           "An unauthenticated attacker can reach the login screen, which "
                           "reveals OS version, hostname and domain information.",
                    raw_file=self.stdout_file,
                ))

            # NLA enforced — screenshot not possible.
            if re.search(r"nla\s*(is\s+)?enforced|requires?\s+nla|nla\s+required|"
                         r"credssp.*required|ssl_required", line, re.I):
                nla_required = True

            # Successful RDP connection info.
            if "[*]" in line and not nla_required and not screenshot_taken:
                # Extract OS/hostname from banner if present.
                banner_match = re.search(
                    r"\[\*\]\s+(.+?)(?:\s*$)", line)
                if banner_match:
                    info = banner_match.group(1).strip()
                    # Only add if it looks like actual info (not just "Starting" etc.)
                    if any(kw in info.lower() for kw in ("windows", "build", "name:", "domain:")):
                        findings.append(FindingData(
                            title="RDP service information",
                            severity="info",
                            target=target,
                            detail=info,
                            raw_file=self.stdout_file,
                        ))

        if nla_required and not screenshot_taken:
            findings.append(FindingData(
                title="RDP requires NLA (screenshot not possible)",
                severity="info",
                target=target,
                detail="The RDP service requires Network Level Authentication. "
                       "The login screen cannot be reached without valid credentials.",
                raw_file=self.stdout_file,
            ))

        if not findings:
            return ParseResult("empty", "nxc RDP produced no recognisable results. "
                               "Check the raw output.", findings)

        if screenshot_taken:
            summary = "RDP screenshot captured — NLA not required"
        elif nla_required:
            summary = "NLA required — no screenshot"
        else:
            summary = f"{len(findings)} finding(s)"
        return ParseResult("success", summary, findings)


module = NetexecRdpModule()
