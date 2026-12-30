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
from modules import _netexec
from modules._netexec import banner_fields, strip_prefix, version_command as nxc_version
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult, strip_ansi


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
    expected_flags = ("rdp", "--port", "--nla-screenshot", "--rdp-timeout")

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
            raise ValueError("The NetExec RDP module needs a host:port service target")

        # nxc rdp has no -p flag: the port is --port.  The old "-p <port>" errored on any
        # non-standard port, so those jobs never ran.
        cmd = ["nxc", "rdp", t.host, "--port", str(t.port),
               "--nla-screenshot", "--rdp-timeout", opts["timeout"]]
        return cmd

    def environment(self, folder: Path) -> dict[str, str]:
        return _netexec.environment(folder)

    def tidy(self, folder: Path) -> None:
        _netexec.tidy(folder)

    def version_command(self) -> list[str]:
        return nxc_version()

    def help_command(self) -> list[str]:
        return ["nxc", "rdp", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        out_path = folder / self.stdout_file
        if not out_path.exists():
            raise ParseError("nxc RDP output file not found")

        raw = strip_ansi(out_path.read_text(errors="replace"))
        lines = [ln.strip() for ln in raw.splitlines() if _netexec.about_host(ln.strip())]
        if not lines:
            # nxc can write nothing (host down, port filtered). That's "no result", not a parse error.
            return ParseResult("empty", "nxc RDP produced no output: the host may be down or the "
                               "port filtered. Check the raw output.")

        findings: list[FindingData] = []
        screenshot_taken = False
        no_capture = False
        nla: bool | None = None
        banner = ""

        for line in lines:
            msg = strip_prefix(line)
            fields = banner_fields(msg)
            if "nla" in fields:                       # (nla:False) / (nla:True)
                nla = fields["nla"].lower() == "true"
            if msg.startswith("[*]"):
                banner = msg[3:].strip()
            # nxc logs the saved file with a highlight (no [+]): "NLA Screenshot saved <path>".
            if re.search(r"screenshot saved|\.png\b", msg, re.I) or list((folder / _netexec.SHOTS).glob("*.png")):
                screenshot_taken = True
            # Reached the service but couldn't grab the image (NLA on, or no desktop data in time).
            if re.search(r"no login screen data|could not connect without nla", msg, re.I):
                no_capture = True

        if screenshot_taken:
            findings.append(FindingData(
                title="RDP login screen captured (NLA not required)",
                severity="unrated", target=target,
                detail="nxc rdp --nla-screenshot captured the login screen, so the service does not "
                       "require Network Level Authentication. An unauthenticated attacker can reach "
                       "the login prompt, which reveals OS, hostname and domain information.",
                raw_file=self.stdout_file))
        elif nla:
            findings.append(FindingData(
                title="RDP requires NLA (screenshot not possible)", severity="info", target=target,
                detail="Network Level Authentication is required; the login screen can't be reached "
                       "without valid credentials." + (f"\n{banner}" if banner else ""),
                raw_file=self.stdout_file))
        elif no_capture:
            findings.append(FindingData(
                title="RDP: NLA not required, but no screenshot captured", severity="unrated",
                target=target,
                detail="nxc reported NLA is off but couldn't capture the login screen in time "
                       "(try a longer timeout). The service still exposes a pre-authentication "
                       "login prompt." + (f"\n{banner}" if banner else ""),
                raw_file=self.stdout_file))

        if banner and any(kw in banner.lower() for kw in ("windows", "build", "name:", "domain:")):
            findings.append(FindingData(
                title="RDP service information", severity="info", target=target,
                detail=banner, raw_file=self.stdout_file))

        if not findings:
            return ParseResult("empty", "nxc RDP produced no recognisable results. "
                               "Check the raw output.", findings)

        if screenshot_taken:
            summary = "RDP screenshot captured — NLA not required"
        elif nla:
            summary = "NLA required — no screenshot"
        elif no_capture:
            summary = "NLA not required, but no screenshot captured"
        else:
            summary = f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = NetexecRdpModule()
