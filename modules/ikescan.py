"""ike-scan: IKE (Internet Key Exchange) VPN endpoint detection and fingerprinting.

Offered the services Nmap identified as isakmp (usually UDP 500). ike-scan sends IKE phase-1
proposals to discover VPN concentrators, fingerprint the implementation, and check for
aggressive mode (which leaks the PSK hash).

The tool writes to stdout, so RunBook saves the raw terminal output as ike-scan.out.

Findings:
- Responsive IKE endpoint is reported as info (the VPN gateway is reachable).
- Aggressive mode supported is flagged as medium (the PSK hash can be captured and cracked).
- Implementation fingerprint (vendor ID) is reported as info.
"""
from __future__ import annotations

import re
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult


class IkescanModule(Module):
    id = "ikescan"
    name = "ike-scan"
    description = "IKE VPN endpoint detection, fingerprinting, and aggressive-mode check."
    binary = "ike-scan"
    apt_package = "ike-scan"
    target_type = "service"
    group = "infra"
    service_names = ("isakmp",)
    service_label = "IKE/VPN"
    family = "vpn"
    order = 70
    stdout_file = "ike-scan.out"
    expected_flags = ("-M", "-A", "--sport", "--id")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Check", [
                Choice("both", "Main mode + aggressive mode"),
                Choice("main", "Main mode only (standard detection)"),
                Choice("aggressive", "Aggressive mode only (PSK hash capture)"),
            ], default="both", production_default="main",
               help="Aggressive mode sends a group name and can capture the PSK hash "
                    "for offline cracking. Main mode is safer for production."),
            Option("transforms", "Transforms", [
                Choice("default", "Default (common transforms)"),
                Choice("all", "All transforms (slower, more thorough)"),
            ], default="default"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The ike-scan module needs a host:port service target")

        cmd = ["ike-scan", "-M"]

        checks = opts["checks"]
        if checks == "aggressive":
            cmd += ["-A", "--id", "vpntest"]
        # For "both", we do main mode first (default); aggressive is a separate run

        if opts["transforms"] == "all":
            cmd.append("--trans=1,2,3,4,5,6,7/1,2,3,4,5,6,7,8/1,2,3,4,5/1,2,3,4,5,6,7,8,9,10,11,12,13,14")

        if t.port != 500:
            cmd += ["--sport=0", f"--dport={t.port}"]

        cmd.append(t.host)
        return cmd

    def version_command(self) -> list[str]:
        return ["ike-scan", "--version"]

    def help_command(self) -> list[str]:
        return ["ike-scan", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        text = self.read_text(folder, self.stdout_file)
        if not text.strip():
            return ParseResult("empty", "No results: ike-scan printed nothing. Check the raw output.")

        lower = text.lower()

        # Check for no response
        if "0 returned handshake" in lower or "0 hosts responded" in lower:
            return ParseResult("empty", "No IKE response from the target. The service may not be "
                               "an IKE endpoint, may be firewalled, or may not accept the "
                               "proposed transforms.")

        findings: list[FindingData] = []
        parts: list[str] = []

        # Check for a successful handshake
        handshake_match = re.search(r"(\d+)\s+returned handshake", text)
        if handshake_match and int(handshake_match.group(1)) > 0:
            findings.append(FindingData(
                title="IKE VPN endpoint detected",
                severity="info", target=target,
                detail=f"ike-scan received a valid IKE handshake response.\n{text[:1000]}",
                raw_file=self.stdout_file))
            parts.append("IKE endpoint responsive")

        # Aggressive mode detection
        if "aggressive mode" in lower and ("handshake returned" in lower or "sa=" in lower):
            findings.append(FindingData(
                title="IKE aggressive mode supported",
                severity="medium", target=target,
                detail="The VPN endpoint supports IKE aggressive mode. In aggressive mode, "
                       "the PSK hash is transmitted in the clear and can be captured for "
                       "offline cracking. This can compromise the VPN's pre-shared key.\n\n"
                       f"{text[:1500]}",
                raw_file=self.stdout_file))
            parts.append("AGGRESSIVE MODE")

        # Vendor ID / implementation fingerprint
        vid_matches = re.findall(r"VID=([^\s(]+(?:\s*\([^)]+\))?)", text)
        if vid_matches:
            vendors = ", ".join(dict.fromkeys(vid_matches))  # deduplicate, preserve order
            findings.append(FindingData(
                title=f"IKE vendor ID: {vendors[:80]}",
                severity="info", target=target,
                detail=f"Vendor IDs reported by ike-scan: {vendors}",
                raw_file=self.stdout_file))
            parts.append(f"vendor: {vendors[:40]}")

        # Transform info
        sa_matches = re.findall(r"SA=\(([^)]+)\)", text)
        if sa_matches:
            transforms = "; ".join(sa_matches[:3])
            findings.append(FindingData(
                title="IKE accepted transforms",
                severity="info", target=target,
                detail=f"Accepted security association transforms:\n{transforms}",
                raw_file=self.stdout_file))

        # Notify messages (informational)
        notify_matches = re.findall(r"Notify message \d+ \(([^)]+)\)", text)
        if notify_matches:
            for msg in dict.fromkeys(notify_matches):
                if "no-proposal-chosen" in msg.lower():
                    parts.append("no proposal chosen for some transforms")

        if not findings:
            # We got output but couldn't parse meaningful findings
            findings.append(FindingData(
                title="ike-scan output", severity="info", target=target,
                detail=text[:2000],
                raw_file=self.stdout_file))

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = IkescanModule()
