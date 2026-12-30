"""NetExec (nxc): SMB null-session enumeration and vulnerability scanning.

Offered the services Nmap identified as microsoft-ds (TCP 445) or netbios-ssn (TCP 139).
NetExec is the modern successor to CrackMapExec and provides both SMB enumeration (shares,
users, groups, password policy) via null sessions and vulnerability scanning modules
(ZeroLogon, PrintNightmare, SMBGhost, coerce attacks).

Each job runs one check: either an enumeration pass (which combines --shares --users --groups
--pass-pol in one command) or a single vulnerability module (-M). Queue multiple jobs to cover
both enumeration and vuln scanning.

Findings:
- Null/guest session access is flagged as unrated.
- Accessible shares with READ or WRITE permissions are flagged as unrated.
- Weak password policy (no complexity, short min length, no lockout) is flagged as unrated.
- Vulnerability scan hits (VULNERABLE) are flagged as critical or high depending on the CVE.
- OS/domain information from the banner is reported as info.
"""
from __future__ import annotations

import re
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules import _netexec
from modules._netexec import banner_fields, strip_prefix, version_command as nxc_version
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult, strip_ansi

# Vulnerability modules and their severities.
VULN_MODULES = {
    "zerologon": ("ZeroLogon (CVE-2020-1472)", "critical"),
    "printnightmare": ("PrintNightmare (CVE-2021-34527)", "critical"),
    "smbghost": ("SMBGhost (CVE-2020-0796)", "critical"),
    "coerce_plus": ("Coerce vulnerabilities", "high"),
}


def _parse_banner(line: str) -> dict[str, str]:
    """Extract OS/domain info from the nxc SMB banner line.

    Example banner:
        [*] Windows 10.0 Build 17763 x64 (name:DC01) (domain:htb.local) (signing:True) (SMBv1:False)
    """
    info: dict[str, str] = {}
    # Pull parenthesised key:value pairs.
    for m in re.finditer(r"\((\w+):([^)]*)\)", line):
        info[m.group(1).lower()] = m.group(2)
    # Pull OS string before the first parenthesised group.
    os_match = re.search(r"\[\*\]\s+(.+?)(?:\s+\()", line)
    if os_match:
        info["os"] = os_match.group(1).strip()
    return info


class NetexecModule(Module):
    id = "netexec"
    name = "NetExec SMB"
    description = "SMB null-session enumeration and vulnerability scanning via netexec."
    binary = "nxc"
    apt_package = "netexec"
    target_type = "service"
    group = "infra"
    service_names = ("microsoft-ds", "netbios-ssn")
    one_target_per_host = True  # SMB connects to the host; don't scan 139 and 445 separately
    service_label = "SMB"
    family = "files"
    order = 57
    stdout_file = "nxc.out"
    ok_exit_codes = (0, 1)
    expected_flags = ("smb", "-u", "-p", "--shares", "--users",
                      "--pass-pol", "-M", "--smb-timeout")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Check", [
                Choice("enum-all", "All enumeration (shares, users, groups, password policy)"),
                Choice("shares", "Shares only"),
                Choice("users", "Users"),
                Choice("pass-pol", "Password policy"),
                Choice("zerologon", "ZeroLogon (CVE-2020-1472)"),
                Choice("printnightmare", "PrintNightmare (CVE-2021-34527)"),
                Choice("smbghost", "SMBGhost (CVE-2020-0796)"),
                Choice("coerce", "Coerce vulnerabilities"),
            ], default="enum-all",
               help="Enumeration uses null-session auth.  Vulnerability checks "
                    "run as individual nxc modules — queue separate jobs for each."),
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
            raise ValueError("The NetExec module needs a host:port service target")

        cmd = ["nxc", "smb", t.host, "-u", "", "-p", ""]

        checks = opts["checks"]
        # --groups was removed from nxc smb ("moved to the ldap protocol"), so it isn't passed.
        if checks == "enum-all":
            cmd += ["--shares", "--pass-pol", "--users"]
        elif checks == "shares":
            cmd.append("--shares")
        elif checks == "users":
            cmd.append("--users")
        elif checks == "pass-pol":
            cmd.append("--pass-pol")
        elif checks == "zerologon":
            cmd += ["-M", "zerologon"]
        elif checks == "printnightmare":
            cmd += ["-M", "printnightmare"]
        elif checks == "smbghost":
            cmd += ["-M", "smbghost"]
        elif checks == "coerce":
            cmd += ["-M", "coerce_plus"]

        cmd += ["--smb-timeout", opts["timeout"]]
        return cmd

    def environment(self, folder: Path) -> dict[str, str]:
        return _netexec.environment(folder)

    def tidy(self, folder: Path) -> None:
        _netexec.tidy(folder)

    def version_command(self) -> list[str]:
        return nxc_version()

    def help_command(self) -> list[str]:
        return ["nxc", "smb", "-h"]

    @staticmethod
    def _infer_checks(folder: Path) -> str:
        """Recover the checks option from the saved command line."""
        cmd_path = folder / "command.txt"
        if cmd_path.exists():
            cmd = cmd_path.read_text(errors="replace")
            if "-M " in cmd:
                for name in ("zerologon", "printnightmare", "smbghost", "coerce_plus"):
                    if name in cmd:
                        return name.replace("_plus", "")
            if "--shares" in cmd and "--users" in cmd:
                return "enum-all"
            if "--shares" in cmd:
                return "shares"
            if "--users" in cmd:
                return "users"
            if "--pass-pol" in cmd:
                return "pass-pol"
        return "enum-all"

    def parse(self, folder: Path, target: str) -> ParseResult:
        out_path = folder / self.stdout_file
        if not out_path.exists():
            raise ParseError("nxc output file not found")

        raw = strip_ansi(out_path.read_text(errors="replace"))
        lines = [ln.strip() for ln in raw.splitlines() if _netexec.about_host(ln.strip())]
        if not lines:
            return ParseResult("empty", "NetExec reported nothing about this host: it may not have answered. "
                               "Check the raw output.")

        findings: list[FindingData] = []
        checks = self._infer_checks(folder)
        banner_info: dict[str, str] = {}

        for line in lines:
            # --- Banner / OS info ---
            if "[*]" in line and not banner_info:
                banner_info = _parse_banner(line)

            # --- Null/guest session ---
            if "[+]" in line and ("Pwn3d" in line or "(Pwn3d!)" in line):
                findings.append(FindingData(
                    title="Administrative access via null session",
                    severity="high",
                    target=target,
                    detail=line,
                    raw_file=self.stdout_file,
                ))
            elif "[+]" in line and re.search(r"\\:", line):
                # Successful null session: [+] domain\:
                findings.append(FindingData(
                    title="Null session authentication accepted",
                    severity="unrated",
                    target=target,
                    detail=line,
                    raw_file=self.stdout_file,
                ))
            elif "[+]" in line and "Guest" in line:
                findings.append(FindingData(
                    title="Guest session authentication accepted",
                    severity="unrated",
                    target=target,
                    detail=line,
                    raw_file=self.stdout_file,
                ))

        # --- Shares ---
        if checks in ("enum-all", "shares"):
            self._parse_shares(lines, target, findings)

        # --- Users ---
        if checks in ("enum-all", "users"):
            self._parse_users(lines, target, findings)

        # --- Password policy ---
        if checks in ("enum-all", "pass-pol"):
            self._parse_pass_pol(lines, target, findings)

        # --- Vulnerability modules ---
        vuln_key = {
            "zerologon": "zerologon",
            "printnightmare": "printnightmare",
            "smbghost": "smbghost",
            "coerce": "coerce_plus",
        }.get(checks)
        # Errors inside a check are logged without the usual protocol and host in front
        crashed = re.search(r"(?:\bERROR\s+|Traceback )[^\n]*", raw)
        untested = self._parse_vuln(lines, target, vuln_key, findings, crashed[0] if crashed else "") if vuln_key else ""

        # --- Banner info finding ---
        if banner_info:
            parts = []
            if "os" in banner_info:
                parts.append(f"OS: {banner_info['os']}")
            if "name" in banner_info:
                parts.append(f"Hostname: {banner_info['name']}")
            if "domain" in banner_info:
                parts.append(f"Domain: {banner_info['domain']}")
            if "signing" in banner_info:
                parts.append(f"Signing: {banner_info['signing']}")
                if banner_info["signing"].lower() == "false":
                    findings.append(FindingData(
                        title="SMB signing not required",
                        severity="unrated",
                        target=target,
                        detail="SMB signing is not required, allowing relay attacks.",
                        raw_file=self.stdout_file,
                    ))
            if "smbv1" in banner_info:
                parts.append(f"SMBv1: {banner_info['smbv1']}")
                if banner_info["smbv1"].lower() == "true":
                    findings.append(FindingData(
                        title="SMBv1 enabled",
                        severity="unrated",
                        target=target,
                        detail="SMBv1 is enabled — vulnerable to EternalBlue and other legacy attacks.",
                        raw_file=self.stdout_file,
                    ))
            if parts:
                findings.append(FindingData(
                    title="SMB service information",
                    severity="info",
                    target=target,
                    detail="; ".join(parts),
                    raw_file=self.stdout_file,
                ))

        if untested:
            return ParseResult("empty", f"{VULN_MODULES[vuln_key][0]}: not tested. {untested}", findings)
        if not findings:
            return ParseResult("empty", "NetExec's output has nothing RunBook recognises. Check the raw output.")
        n_findings = len(findings)
        summary = f"NetExec produced {n_findings} finding{'s' if n_findings != 1 else ''}"
        return ParseResult(status="ok", summary=summary, findings=findings)

    # ------------------------------------------------------------------
    # Sub-parsers
    # ------------------------------------------------------------------

    def _parse_shares(self, lines: list[str], target: str,
                      findings: list[FindingData]) -> None:
        """Parse enumerated shares from nxc output.

        nxc share output looks like (each line prefixed with protocol/IP/port/hostname):
            [*] Enumerated shares
            Share           Permissions     Remark
            -----           -----------     ------
            ADMIN$                          Remote Admin
            IPC$            READ            Remote IPC
            NETLOGON        READ            Logon server share
            Data            READ,WRITE      Company data
        """
        in_shares = False
        seen_shares: set[str] = set()
        for line in lines:
            if "Enumerated shares" in line or "Enumerated share" in line:
                in_shares = True
                continue
            if not in_shares:
                continue
            if "-----" in line:
                continue
            # End of shares section on next [*] or [+] that's not about shares.
            if ("[*]" in line or "[+]" in line) and "share" not in line.lower():
                in_shares = False
                continue
            content = strip_prefix(line)
            if not content or content.startswith("Share ") or content.startswith("-----"):
                continue
            # Match: SHARENAME  PERMISSIONS  [TYPE]  REMARK.  Current nxc adds a Type column
            # (DISKTREE/IPC/...); older versions don't.  Shares with no READ/WRITE (ADMIN$, IPC$)
            # don't match and aren't reported as accessible, which is correct.
            share_match = re.match(
                r"(\S+)\s+(READ,\s*WRITE|READ|WRITE)\s+(.*)", content)
            if share_match:
                share_name = share_match.group(1)
                perms = share_match.group(2).replace(" ", "")
                remark = re.sub(r"^(DISKTREE|IPC|PRINTQ|DEVICE|CLUSTER\S*)\s+", "",
                                share_match.group(3)).strip()
                if share_name not in seen_shares:
                    seen_shares.add(share_name)
                    findings.append(FindingData(
                        title=f"Accessible share: {share_name}",
                        severity="unrated",
                        target=target,
                        detail=f"Share: {share_name} — Permissions: {perms}"
                               + (f" — {remark}" if remark else ""),
                        raw_file=self.stdout_file,
                    ))

    def _parse_users(self, lines: list[str], target: str,
                     findings: list[FindingData]) -> None:
        """Parse enumerated users from nxc's users table.

        nxc prints a header row and then one row per user, and a count line afterwards:
            -Username-                    -Last PW Set-       -BadPW- -Description-
            Administrator                 2026-01-02 10:00:00 0       Built-in account
            [*] Enumerated 3 local users: CORP
        The count line's trailing word is the domain, not a user — reading it as a username was the bug.
        """
        users: list[str] = []
        reported: int | None = None
        in_table = False
        for line in lines:
            msg = strip_prefix(line)
            count = re.search(r"Enumerated\s+(\d+)\s+(?:local|domain)\s+users", msg, re.I)
            if count:
                reported = int(count.group(1))
                in_table = False
                continue
            if msg.startswith("-Username-"):
                in_table = True
                continue
            if in_table:
                if not msg or msg[0] in "[+-" or msg.startswith("Writing "):
                    in_table = False
                    continue
                name = msg.split()[0]
                if name and not name.startswith("-"):
                    users.append(name)

        total = len(users) or reported or 0
        if total == 0:
            return
        if users:
            capped = users[:100]
            detail = "Users enumerated:\n" + "\n".join(f"  • {u}" for u in capped)
            if len(users) > 100:
                detail += f"\n  … and {len(users) - 100} more"
        else:
            # A null session often can't read the SAMR user list, so the count is 0 and no rows print.
            detail = ("nxc reported users but printed no usernames — a null session usually can't read "
                      "the SAMR user list. Re-run with credentials to enumerate users.")
        findings.append(FindingData(
            title=f"Enumerated {total} domain user{'s' if total != 1 else ''}",
            severity="info",
            target=target,
            detail=detail,
            raw_file=self.stdout_file,
        ))

    def _parse_pass_pol(self, lines: list[str], target: str,
                        findings: list[FindingData]) -> None:
        """Parse password policy from nxc --pass-pol output."""
        policy_lines: list[str] = []
        for line in lines:
            if any(kw in line.lower() for kw in ("minimum password length",
                                                   "password history length",
                                                   "lockout threshold",
                                                   "lockout duration",
                                                   "lockout observation",
                                                   "password complexity",
                                                   "domain password complex",
                                                   "minimum password age",
                                                   "maximum password age")):
                clean = strip_prefix(line)
                if clean:
                    policy_lines.append(clean)

        if policy_lines:
            detail = "Password policy:\n" + "\n".join(f"  {p}" for p in policy_lines)
            findings.append(FindingData(
                title="Password policy retrieved",
                severity="info",
                target=target,
                detail=detail,
                raw_file=self.stdout_file,
            ))

            # Flag weak policy settings.
            joined = "\n".join(policy_lines).lower()
            if re.search(r"minimum password length:\s*0", joined):
                findings.append(FindingData(
                    title="No minimum password length",
                    severity="unrated",
                    target=target,
                    detail="The domain password policy has no minimum password length requirement.",
                    raw_file=self.stdout_file,
                ))
            elif re.search(r"minimum password length:\s*([1-7])\b", joined):
                match = re.search(r"minimum password length:\s*(\d+)", joined)
                if match:
                    findings.append(FindingData(
                        title=f"Weak minimum password length ({match.group(1)} characters)",
                        severity="unrated",
                        target=target,
                        detail=f"The domain requires only {match.group(1)}-character passwords.",
                        raw_file=self.stdout_file,
                    ))
            if re.search(r"lockout threshold:\s*(0|none)", joined, re.I):
                findings.append(FindingData(
                    title="No account lockout threshold",
                    severity="unrated",
                    target=target,
                    detail="Accounts are not locked out after failed login attempts, "
                           "allowing unlimited brute-force attempts.",
                    raw_file=self.stdout_file,
                ))
            if (re.search(r"password complexity:\s*(disabled|0)", joined, re.I)
                    or re.search(r"password complexity flags:\s*0+\b", joined, re.I)
                    or re.search(r"domain password complex:\s*0\b", joined, re.I)):
                findings.append(FindingData(
                    title="Password complexity not enforced",
                    severity="unrated",
                    target=target,
                    detail="The domain does not enforce password complexity requirements.",
                    raw_file=self.stdout_file,
                ))

    def _parse_vuln(self, lines: list[str], target: str, vuln_key: str,
                    findings: list[FindingData], crashed: str = "") -> str:
        """Parse vulnerability module results. Returns why there's no verdict, or "" if there is one: a host is
        only called not vulnerable when NetExec tested it and that's what it found."""
        vuln_name, default_severity = VULN_MODULES.get(vuln_key, (vuln_key, "high"))
        messages = [strip_prefix(line) for line in lines]
        errors = [m for m in messages if m.startswith("[-]")] + ([f"[-] {re.sub(r'  +', ' ', crashed)}"] if crashed else [])
        logged_in = any(m.startswith("[+]") for m in messages)

        # coerce_plus prints the verb first, then the method: "VULNERABLE, PetitPotam".
        # The old regex expected method-first, never matched, and reported exploitable hosts as safe.
        if vuln_key == "coerce_plus":
            methods: list[str] = []
            for msg in messages:
                match = re.search(r"VULNERABLE,\s*([A-Za-z]+)", msg)
                if match:
                    methods.append(match.group(1))
            if methods:
                for method in dict.fromkeys(methods):   # de-duplicate, keep order
                    findings.append(FindingData(
                        title=f"Coerce: {method} is exploitable",
                        severity="high",
                        target=target,
                        detail=f"nxc coerce_plus reported {method} as VULNERABLE.",
                        raw_file=self.stdout_file,
                    ))
            elif errors:
                return f"NetExec said: {errors[-1][3:].strip()}"
            elif not logged_in:
                return "NetExec only runs this check after logging in, and it didn't."
            else:
                findings.append(FindingData(
                    title=f"{vuln_name}: none reported",
                    severity="info",
                    target=target,
                    detail="NetExec logged in with a null session and reported no coerce attack vectors.",
                    raw_file=self.stdout_file,
                ))
            return ""

        # Single-CVE modules: ZeroLogon, PrintNightmare, SMBGhost.  As well as VULNERABLE / NOT
        # VULNERABLE, these report "probably patched" and, for a non-DC, a DCERPCException — neither
        # of which the old code recognised, so a patched host produced no finding at all.
        for msg in messages:
            upper = msg.upper()
            if "NOT VULNERABLE" in upper:
                findings.append(FindingData(f"{vuln_name}: not vulnerable", "info",
                                            target, msg, self.stdout_file))
                return ""
            if "PATCHED" in upper:
                findings.append(FindingData(f"{vuln_name}: not vulnerable (target appears patched)",
                                            "info", target, msg, self.stdout_file))
                return ""
            if "PROBABLY NOT A DC" in upper or "DCERPCEXCEPTION" in upper:
                findings.append(FindingData(f"{vuln_name}: could not be tested", "info",
                                            target, msg, self.stdout_file))
                return f"NetExec said: {msg.removeprefix('[-]').strip()}"
            if "VULNERABLE" in upper:   # also matches "Potentially vulnerable" (SMBGhost)
                findings.append(FindingData(f"{vuln_name}: VULNERABLE", default_severity,
                                            target, msg, self.stdout_file))
                return ""
        if errors:
            return f"NetExec said: {errors[-1][3:].strip()}"
        if not logged_in:
            return "NetExec only runs this check after logging in, and it didn't."
        return ("NetExec logged in but gave no verdict. It says nothing both when a host isn't vulnerable and when the "
                "check is cut short, so run the command in a terminal with --debug added to see which.")


module = NetexecModule()
