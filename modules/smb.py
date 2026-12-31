"""enum4linux-ng: SMB/NetBIOS enumeration against Windows and Samba systems.

Offered the services Nmap identified as microsoft-ds (TCP 445) or netbios-ssn (TCP 139).
enum4linux-ng wraps rpcclient, smbclient, net and nmblookup to enumerate shares, users, groups,
password policy, OS information and more.

By default it runs with -A (all simple enumeration) which covers users, groups, shares, password
policy, OS info, printers and a NetBIOS lookup. The -oJ flag writes structured JSON output that
the parser reads.

Findings:
- Null session access is flagged as unrated (significant on external infrastructure tests).
- Accessible shares are listed, with anonymous/guest access flagged as unrated.
- Password policy details (lockout, complexity, min length) are reported as info.
- Users and groups enumerated via RPC or RID cycling are reported as info.
- OS information and domain details are reported as info.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult


class SmbModule(Module):
    id = "smb"
    name = "SMB (enum4linux-ng)"
    description = "SMB enumeration: shares, users, groups, password policy, OS info."
    binary = "enum4linux-ng"
    apt_package = "enum4linux-ng"
    target_type = "service"
    group = "infra"
    service_names = ("microsoft-ds", "netbios-ssn")
    one_target_per_host = True  # SMB connects to the host; don't scan 139 and 445 separately
    service_label = "SMB"
    family = "files"
    order = 56
    stdout_file = "enum4linux-ng.out"
    expected_flags = ("-A", "-As", "-oJ", "-t", "-u", "-p", "-R", "-S", "-U", "-G", "-P", "-O")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "All simple enumeration (-A): users, groups, shares, policy, OS, printers"),
                Choice("all-no-netbios", "All without NetBIOS lookup (-As, faster)"),
                Choice("shares", "Shares only (-S)"),
                Choice("users", "Users and groups only (-U -G)"),
            ], default="all-no-netbios",
               help="All simple enumeration covers users, groups, shares, password policy, "
                    "OS info, printers and a NetBIOS lookup."),
            Option("rid", "RID cycling", [
                Choice("off", "Off"),
                Choice("on", "On (-R, enumerates users by brute-forcing RIDs)"),
            ], default="off",
               help="RID cycling discovers users even when null sessions are restricted. "
                    "It's slower and may trigger account lockout detection."),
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
            raise ValueError("The SMB module needs a host:port service target")

        checks = opts["checks"]
        cmd = ["enum4linux-ng"]
        if checks == "all":
            cmd.append("-A")
        elif checks == "all-no-netbios":
            cmd.append("-As")
        elif checks == "shares":
            cmd.append("-S")
        elif checks == "users":
            cmd += ["-U", "-G"]

        if opts["rid"] == "on":
            cmd.append("-R")

        cmd += ["-oJ", "./enum4linux-ng", "-t", opts["timeout"]]
        # enum4linux-ng takes the target as a positional argument (host only, no port)
        # It connects to the standard SMB ports itself
        cmd.append(t.host)
        return cmd

    def version_command(self) -> list[str]:
        return ["enum4linux-ng", "-h"]

    def help_command(self) -> list[str]:
        return ["enum4linux-ng", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        # enum4linux-ng writes JSON to <name>.json when given -oJ <name>
        json_path = folder / "enum4linux-ng.json"
        if not json_path.exists():
            # Fall back to stdout parsing
            text = self.read_text(folder, self.stdout_file)
            if not text.strip():
                return ParseResult("empty", "No results: enum4linux-ng printed nothing. "
                                   "Check the raw output.")
            lower = text.lower()
            if "could not connect" in lower or "connection refused" in lower:
                return ParseResult("empty", "Could not connect to the SMB service. "
                                   "Check the raw output.")
            if "access denied" in lower and "shares" not in lower:
                return ParseResult("empty", "Access denied. The service may require "
                                   "credentials. Check the raw output.")
            # No JSON but we have stdout — report what we can
            return ParseResult("empty", "enum4linux-ng didn't write its results file. "
                               "Check enum4linux-ng.out.",
                               [FindingData("enum4linux-ng results (raw output only)", "info",
                                            target, "JSON output wasn't written. Review the "
                                            "raw terminal output for results.",
                                            self.stdout_file)])

        try:
            data = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise ParseError(f"enum4linux-ng.json is not valid JSON ({exc})") from exc
        if not isinstance(data, dict):
            raise ParseError("enum4linux-ng.json doesn't contain a JSON object")

        findings: list[FindingData] = []
        parts: list[str] = []

        def add(title: str, severity: str, detail: str) -> None:
            findings.append(FindingData(title, severity, target, detail, "enum4linux-ng.json"))

        # --- Sessions: null session, guest session ---
        # enum4linux-ng reports each session type as a boolean under "sessions"
        # ({"sessions_possible": true, "null": true, "guest": true, ...}), not as a nested object.
        # The old code expected a dict per type and so never reported null or guest sessions.
        sessions = data.get("sessions") or {}
        if isinstance(sessions, dict):
            for session_type in ("null", "guest"):
                if sessions.get(session_type) is True:
                    add(f"SMB {session_type} session allowed", "unrated",
                        f"The server allows {session_type} session access (no credentials). "
                        "This may expose shares, users and other information to "
                        "unauthenticated attackers.")
                    parts.append(f"{session_type} session")

        # --- OS information ---
        os_info = data.get("os_info") or {}
        if isinstance(os_info, dict) and os_info:
            os_name = os_info.get("OS", "")
            os_version = os_info.get("OS version", "")
            os_build = os_info.get("OS build", "")
            smb_domain = os_info.get("Domain", "")
            detail_lines = [f"  {k}: {v}" for k, v in os_info.items() if v]
            title = f"SMB OS info: {os_name}" if os_name else "SMB OS information"
            if os_version:
                title += f" {os_version}"
            add(title, "info", "Operating system information:\n" + "\n".join(detail_lines))
            if smb_domain:
                parts.append(f"domain: {smb_domain}")

        # --- Shares ---
        shares = data.get("shares") or {}
        if isinstance(shares, dict) and shares:
            accessible = []
            all_shares = []
            for name, info in shares.items():
                if not isinstance(info, dict):
                    continue
                share_type = info.get("type", "")
                comment = info.get("comment", "")
                access = info.get("access") or {}
                mapping = access.get("mapping", "")
                listing = access.get("listing", "")
                readable = mapping == "ok" or listing == "ok"
                all_shares.append(f"  {name} ({share_type})"
                                  + (f" — {comment}" if comment else "")
                                  + (f" [mapping: {mapping}, listing: {listing}]"
                                     if mapping or listing else ""))
                if readable:
                    accessible.append(name)

            if accessible:
                # One finding for each, named as NetExec names them, so the same share from both is one issue.
                for name in accessible:
                    add(f"Accessible share: {name}", "unrated",
                        next(line.strip() for line in all_shares if line.startswith(f"  {name} (")))
                add(f"SMB: {len(accessible)} accessible share(s) (of {len(all_shares)})", "info",
                    "Accessible:\n" + "\n".join(f"  {s}" for s in accessible)
                    + "\n\nAll shares:\n" + "\n".join(all_shares))
                parts.append(f"{len(accessible)} accessible share(s)")
            else:
                add(f"SMB: {len(all_shares)} share(s) found, none accessible",
                    "info", "Shares found:\n" + "\n".join(all_shares))
                parts.append(f"{len(all_shares)} share(s), none accessible")

        # --- Users ---
        users = data.get("users") or {}
        if isinstance(users, dict) and users:
            user_list = []
            for rid, info in users.items():
                if isinstance(info, dict):
                    username = info.get("username", rid)
                    user_list.append(f"  {username} (RID {rid})")
                else:
                    user_list.append(f"  {info}")
            cap = 100
            listing = "\n".join(user_list[:cap])
            if len(user_list) > cap:
                listing += f"\n  ... ({len(user_list) - cap} more)"
            add(f"SMB: {len(user_list)} user(s) enumerated", "info",
                f"Users discovered via SMB enumeration:\n{listing}")
            parts.append(f"{len(user_list)} user(s)")

        # --- Groups ---
        groups = data.get("groups") or {}
        if isinstance(groups, dict) and groups:
            group_list = []
            for rid, info in groups.items():
                if isinstance(info, dict):
                    name = info.get("groupname", rid)
                    gtype = info.get("type", "")
                    group_list.append(f"  {name} ({gtype}, RID {rid})")
                else:
                    group_list.append(f"  {info}")
            add(f"SMB: {len(group_list)} group(s) enumerated", "info",
                "Groups discovered:\n" + "\n".join(group_list[:50])
                + (f"\n  ... ({len(group_list) - 50} more)" if len(group_list) > 50 else ""))
            parts.append(f"{len(group_list)} group(s)")

        # --- Password policy ---
        policy = data.get("policy") or {}
        if isinstance(policy, dict) and policy:
            detail_lines = []
            for section, values in policy.items():
                if isinstance(values, dict):
                    detail_lines.append(f"{section}:")
                    for k, v in values.items():
                        detail_lines.append(f"  {k}: {v}")
                        # Flag weak policy settings
                        if "minimum password length" in k.lower():
                            try:
                                length = int(str(v).split()[0])
                                if length == 0:
                                    add("SMB: no minimum password length required", "unrated",
                                        f"The domain password policy sets no minimum length ({k}: {v}).")
                                elif length < 8:
                                    add(f"SMB: weak minimum password length ({length})", "unrated",
                                        f"The domain password policy allows short passwords ({k}: {v}).")
                            except (ValueError, IndexError):
                                pass
                        # enum4linux-ng's key is "Lockout threshold" and its value is "None" when
                        # no lockout is set (not 0), so match the shorter key and treat None/0 alike.
                        if "lockout threshold" in k.lower():
                            first = str(v).split()[0] if str(v).split() else ""
                            if first.lower() in ("none", "0"):
                                add("SMB: no account lockout threshold", "unrated",
                                    f"No account lockout is configured ({k}: {v}). "
                                    "Brute-force attacks won't trigger lockouts.")
            add("SMB password policy", "info",
                "Password and lockout policy:\n" + "\n".join(detail_lines))
            parts.append("password policy")

        # --- Domain SID ---
        domain_sid = data.get("domain_sid")
        if domain_sid and isinstance(domain_sid, str):
            add(f"Domain SID: {domain_sid}", "info",
                f"The domain SID is {domain_sid}")

        # --- RPC domain info ---
        rpc_info = data.get("rpc_domain_info") or {}
        if isinstance(rpc_info, dict) and rpc_info:
            domain_name = rpc_info.get("Domain Name", "")
            domain_sid_rpc = rpc_info.get("Domain Sid", "")
            if domain_name and domain_name not in str(parts):
                parts.append(f"domain: {domain_name}")

        # --- Printers ---
        printers = data.get("printers") or {}
        if isinstance(printers, dict) and printers:
            add(f"SMB: {len(printers)} printer(s) shared", "info",
                "Shared printers:\n" + "\n".join(f"  {name}" for name in printers))

        # --- Errors reported by enum4linux-ng ---
        errors = data.get("errors") or {}
        error_parts, failed = [], []
        if isinstance(errors, dict):
            for section, detail in errors.items():
                error_parts.append(f"  {section}: {detail}")
                if _check_failed(detail):
                    failed.append(section)
        errors_found = FindingData("enum4linux-ng errors", "info", target,
                                   "Errors reported:\n" + "\n".join(error_parts), "enum4linux-ng.json")
        if error_parts and not findings:
            return ParseResult("empty", "enum4linux-ng couldn't enumerate the target. Check the raw output.",
                               [errors_found])

        if not findings:
            return ParseResult("empty", "No SMB results: enum4linux-ng returned no data. "
                               "Check the raw output.", findings)

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        if failed:
            findings.append(errors_found)
            return ParseResult("partial", f"Partial: enum4linux-ng reported errors in {', '.join(failed)}, so what "
                               f"it didn't list there may still exist. {summary}", findings)
        return ParseResult("ok", summary, findings)


def _check_failed(detail) -> bool:
    """Is this section of enum4linux-ng's errors a check that couldn't be done? A host that isn't a domain
    controller always refuses LDAP, which only says that nothing listens there."""
    if isinstance(detail, dict):
        return any(_check_failed(value) for value in detail.values())
    if isinstance(detail, list):
        return any(_check_failed(value) for value in detail)
    return not re.match(r"Could not connect to LDAPS? on \d+/tcp", str(detail))


module = SmbModule()
