"""NetExec NFS: enumeration of NFS services via netexec (nxc nfs).

Offered for services Nmap identified as nfs or rpcbind.

Checks available:
- enum-all   — runs the base scan (versions + root escape) and --shares together.
- shares     — list exported NFS shares with access lists.
- enum-shares — recursively enumerate files across all shares (depth 3).

The base scan (`nxc nfs <ip>`) always runs. It reports NFS versions
and whether the root escape vulnerability is present.

Findings:
- Root escape enabled is flagged high — an attacker can read the
  entire filesystem through the NFS export.
- Shares exported to everyone (*) are flagged medium.
- NFS version and share information is reported as info.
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


class NetexecNfsModule(Module):
    id = "netexec-nfs"
    name = "NetExec NFS"
    description = "NFS share enumeration and root escape check via netexec."
    binary = "nxc"
    apt_package = "netexec"
    target_type = "service"
    group = "infra"
    service_names = ("nfs", "rpcbind")
    service_label = "NFS"
    family = "files"
    order = 58
    stdout_file = "nxc-nfs.out"
    ok_exit_codes = (0, 1)
    expected_flags = ("nfs", "--shares", "--timeout")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("enum-all", "Enumerate all (versions + shares)"),
                Choice("shares", "List shares only"),
                Choice("enum-shares", "Recursive file listing (depth 3)"),
            ], default="enum-all"),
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
            raise ValueError("The NetExec NFS module needs a host:port service target")

        cmd = ["nxc", "nfs", t.host]

        # Non-standard port.
        if t.port not in (111, 2049):
            cmd += ["--port", str(t.port)]

        checks = opts["checks"]
        if checks == "enum-all":
            cmd.append("--shares")
        elif checks == "shares":
            cmd.append("--shares")
        elif checks == "enum-shares":
            cmd.append("--enum-shares")

        cmd += ["--timeout", opts["timeout"]]
        return cmd

    def parse(self, folder: Path, target: str, opts: dict[str, str],
              ctx: Context) -> ParseResult:
        out_path = folder / self.stdout_file
        if not out_path.exists():
            raise ParseError("nxc NFS output file not found")

        raw = _strip_ansi(out_path.read_text(errors="replace"))
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        if not lines:
            raise ParseError("nxc NFS produced no output")

        findings: list[FindingData] = []
        versions: str | None = None
        root_escape: bool | None = None
        shares: list[str] = []
        world_shares: list[str] = []

        for line in lines:
            # Version info: "Versions: 3, 4" or similar
            ver_match = re.search(r"[Vv]ersions?[:\s]+([234][,\s234]*)", line)
            if ver_match:
                versions = ver_match.group(1).strip().rstrip(",")

            # Root escape detection
            if re.search(r"root\s*escape", line, re.I):
                if re.search(r"True|Yes|enabled", line, re.I):
                    root_escape = True
                elif re.search(r"False|No|disabled", line, re.I):
                    root_escape = False

            # Share lines — look for paths like /var/nfs or /export
            # nxc shows shares with access lists: "/path  *" or "/path  192.168.0.0/24"
            # Strip the nxc prefix first to avoid matching [*] indicator.
            content = re.sub(r"^\S+\s+\S+\s+\d+\s+\[\S\]\s*", "", line)
            share_match = re.search(r"(/\S+)", content)
            if share_match:
                share_path = share_match.group(1)
                # Only count as a share if the line has access-list-like info
                # after the path (permissions, sizes, or access list entries).
                after_path = content[share_match.end():]
                if after_path.strip():
                    shares.append(share_path)
                    # World-accessible: access list is literally "*"
                    # Match standalone * not inside brackets or IP ranges.
                    if re.search(r"(?<!\[)\*(?!\])", after_path):
                        world_shares.append(share_path)

        # Root escape finding
        if root_escape is True:
            findings.append(FindingData(
                title="NFS root escape enabled",
                severity="high",
                target=target,
                detail="The NFS server allows root escape. An attacker with access "
                       "to an exported share can traverse to the root filesystem, "
                       "potentially reading /etc/shadow, SSH keys, and other "
                       "sensitive files.",
                raw_file=self.stdout_file,
            ))
        elif root_escape is False:
            findings.append(FindingData(
                title="NFS root escape not available",
                severity="info",
                target=target,
                detail="The NFS server does not allow root escape.",
                raw_file=self.stdout_file,
            ))

        # Version info
        if versions:
            findings.append(FindingData(
                title=f"NFS versions supported: {versions}",
                severity="info",
                target=target,
                detail=f"The NFS server supports version(s): {versions}.",
                raw_file=self.stdout_file,
            ))

        # World-accessible shares
        for share in world_shares:
            findings.append(FindingData(
                title=f"NFS share exported to everyone: {share}",
                severity="medium",
                target=target,
                detail=f"The NFS export '{share}' has an access list of '*', "
                       "meaning any host on the network can mount it. This may "
                       "expose sensitive files to unauthorized users.",
                raw_file=self.stdout_file,
            ))

        # All shares as info (excluding already-reported world shares)
        non_world = [s for s in shares if s not in world_shares]
        if non_world:
            share_list = ", ".join(non_world)
            findings.append(FindingData(
                title=f"NFS shares enumerated ({len(non_world)} restricted)",
                severity="info",
                target=target,
                detail=f"The following NFS shares have restricted access lists: "
                       f"{share_list}.",
                raw_file=self.stdout_file,
            ))

        if not findings:
            return ParseResult("empty", "nxc NFS produced no recognisable results. "
                               "Check the raw output.", findings)

        # Build summary
        parts = []
        if root_escape is True:
            parts.append("root escape ENABLED")
        if world_shares:
            parts.append(f"{len(world_shares)} world-accessible share(s)")
        if shares:
            parts.append(f"{len(shares)} share(s) total")
        elif versions:
            parts.append(f"NFS {versions}")
        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("success", summary, findings)


module = NetexecNfsModule()
