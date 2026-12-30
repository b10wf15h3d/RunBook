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
from modules import _netexec
from modules._netexec import strip_prefix, version_command as nxc_version
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult, strip_ansi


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
    expected_flags = ("nfs", "--shares", "--nfs-timeout")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("enum-all", "Versions and shares"),
                Choice("enum-shares", "Recursive file listing (depth 3)"),
            ], default="enum-all"),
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

        cmd += ["--nfs-timeout", opts["timeout"]]
        return cmd

    def environment(self, folder: Path) -> dict[str, str]:
        return _netexec.environment(folder)

    def tidy(self, folder: Path) -> None:
        _netexec.tidy(folder)

    def version_command(self) -> list[str]:
        return nxc_version()

    def help_command(self) -> list[str]:
        return ["nxc", "nfs", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        out_path = folder / self.stdout_file
        if not out_path.exists():
            raise ParseError("nxc NFS output file not found")

        raw = strip_ansi(out_path.read_text(errors="replace"))
        lines = [ln.strip() for ln in raw.splitlines() if _netexec.about_host(ln.strip())]
        if not lines:
            return ParseResult("empty", "NetExec reported nothing about this service: it may not have answered. "
                               "Check the raw output.")

        findings: list[FindingData] = []
        versions: str | None = None
        root_escape: bool | None = None
        shares: list[str] = []
        world_shares: list[str] = []

        for line in lines:
            msg = strip_prefix(line)

            # Version and root escape: "Supported NFS versions: (3, 4) (root escape:False)"
            ver_match = re.search(r"versions?[:\s]*\(([\d,\s]+)\)", msg, re.I)
            if ver_match:
                versions = ", ".join(v.strip() for v in ver_match.group(1).split(",") if v.strip())
            if re.search(r"root\s*escape", msg, re.I):
                if re.search(r"root\s*escape[:\s]*(True|Yes|enabled)", msg, re.I):
                    root_escape = True
                elif re.search(r"root\s*escape[:\s]*(False|No|disabled)", msg, re.I):
                    root_escape = False

            # Share rows from nxc's table.  Columns: UID  Perms  Storage-Usage  Share  Access-List
            #   0          rw-      14.1GB/252.0GB   /data            Everyone
            # The old code grabbed the first "/..." token, which matched inside the storage figure
            # (14.1GB/252.0GB) and reported the share path as "/252.0GB".
            row = re.match(r"\S+\s+[rwx-]{3}\s+\S+\s+(/\S+)\s+(.+)$", msg)
            if row:
                share_path = row.group(1)
                access_list = row.group(2).strip()
                shares.append(share_path)
                # nxc prints the group name for an export; "Everyone" is an export to "*".
                if access_list == "Everyone" or re.search(r"(?<![\w/])\*", access_list):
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
        return ParseResult("ok", summary, findings)


module = NetexecNfsModule()
