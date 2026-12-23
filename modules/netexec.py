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
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

# Vulnerability modules and their severities.
VULN_MODULES = {
    "zerologon": ("ZeroLogon (CVE-2020-1472)", "critical"),
    "printnightmare": ("PrintNightmare (CVE-2021-34527)", "critical"),
    "smbghost": ("SMBGhost (CVE-2020-0796)", "critical"),
    "coerce_plus": ("Coerce vulnerabilities", "high"),
}


def _strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from nxc's coloured output."""
    return ANSI_RE.sub("", text)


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
    service_label = "SMB"
    family = "files"
    order = 57
    stdout_file = "nxc.out"
    ok_exit_codes = (0, 1)
    expected_flags = ("smb", "-u", "-p", "--shares", "--users", "--groups",
                      "--pass-pol", "-M", "--timeout")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Check", [
                Choice("enum-all", "All enumeration (shares, users, groups, password policy)"),
                Choice("shares", "Shares only"),
                Choice("users", "Users and groups"),
                Choice("pass-pol", "Password policy"),
                Choice("zerologon", "ZeroLogon (CVE-2020-1472)"),
                Choice("printnightmare", "PrintNightmare (CVE-2021-34527)"),
                Choice("smbghost", "SMBGhost (CVE-2020-0796)"),
                Choice("coerce", "Coerce vulnerabilities"),
            ], default="enum-all", production_default="enum-all",
               help="Enumeration uses null-session auth.  Vulnerability checks "
                    "run as individual nxc modules — queue separate jobs for each."),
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
            raise ValueError("The NetExec module needs a host:port service target")

        cmd = ["nxc", "smb", t.host, "-u", "", "-p", ""]

        checks = opts["checks"]
        if checks == "enum-all":
            cmd += ["--shares", "--pass-pol", "--users", "--groups"]
        elif checks == "shares":
            cmd.append("--shares")
        elif checks == "users":
            cmd += ["--users", "--groups"]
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

        cmd += ["--timeout", opts["timeout"]]
        return cmd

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

        raw = _strip_ansi(out_path.read_text(errors="replace"))
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        if not lines:
            raise ParseError("nxc produced no output")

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
        if vuln_key:
            self._parse_vuln(lines, target, vuln_key, findings)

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

        n_findings = len(findings)
        summary = f"NetExec produced {n_findings} finding{'s' if n_findings != 1 else ''}"
        return ParseResult(status="success", summary=summary, findings=findings)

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
            # Strip the nxc prefix (protocol + IP + port + hostname + whitespace).
            content = re.sub(r"^\S+\s+\S+\s+\d+\s+\S+\s+", "", line).strip()
            if not content or content.startswith("Share ") or content.startswith("-----"):
                continue
            # Match: SHARENAME  PERMISSIONS  REMARK (permissions may be absent).
            share_match = re.match(
                r"(\S+)\s+(READ,\s*WRITE|READ|WRITE)\s*(.*)", content)
            if share_match:
                share_name = share_match.group(1)
                perms = share_match.group(2).replace(" ", "")
                if share_name not in seen_shares:
                    seen_shares.add(share_name)
                    findings.append(FindingData(
                        title=f"Accessible share: {share_name}",
                        severity="unrated",
                        target=target,
                        detail=f"Share: {share_name} — Permissions: {perms}",
                        raw_file=self.stdout_file,
                    ))

    def _parse_users(self, lines: list[str], target: str,
                     findings: list[FindingData]) -> None:
        """Parse enumerated users/groups from nxc output."""
        users: list[str] = []
        groups: list[str] = []
        for line in lines:
            # Users: [*] user1  or  Enumerated domain user: ...
            user_match = re.search(r"Enumerated.*user.*?:\s*(.+)", line, re.I)
            if user_match:
                users.append(user_match.group(1).strip())
            group_match = re.search(r"Enumerated.*group.*?:\s*(.+)", line, re.I)
            if group_match:
                groups.append(group_match.group(1).strip())
            # Alternate format: badpwdcount lines.
            rid_match = re.search(r"(\S+\\[\w\s.$-]+)\s+\(.*?badpwdcount:", line)
            if rid_match:
                users.append(rid_match.group(1).strip())

        if users:
            capped = users[:50]
            detail = "Users enumerated:\n" + "\n".join(f"  • {u}" for u in capped)
            if len(users) > 50:
                detail += f"\n  … and {len(users) - 50} more"
            findings.append(FindingData(
                title=f"Enumerated {len(users)} domain user{'s' if len(users) != 1 else ''}",
                severity="info",
                target=target,
                detail=detail,
                raw_file=self.stdout_file,
            ))
        if groups:
            capped = groups[:30]
            detail = "Groups enumerated:\n" + "\n".join(f"  • {g}" for g in capped)
            findings.append(FindingData(
                title=f"Enumerated {len(groups)} domain group{'s' if len(groups) != 1 else ''}",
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
                                                   "minimum password age",
                                                   "maximum password age")):
                clean = re.sub(r"^.*?\]\s*", "", line).strip()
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
            if re.search(r"password complexity:\s*(disabled|0)", joined, re.I):
                findings.append(FindingData(
                    title="Password complexity not enforced",
                    severity="unrated",
                    target=target,
                    detail="The domain does not enforce password complexity requirements.",
                    raw_file=self.stdout_file,
                ))

    def _parse_vuln(self, lines: list[str], target: str, vuln_key: str,
                    findings: list[FindingData]) -> None:
        """Parse vulnerability module results."""
        vuln_name, default_severity = VULN_MODULES.get(vuln_key, (vuln_key, "high"))

        # coerce_plus reports individual methods — parse those specifically.
        if vuln_key == "coerce_plus":
            any_vuln = False
            for line in lines:
                coerce_match = re.search(
                    r"(PetitPotam|DFSCoerce|ShadowCoerce|"
                    r"MSEFSRPCCoerce|PrinterBug|MSFSSAgent)"
                    r".*?(VULNERABLE|Not vulnerable)", line, re.I)
                if coerce_match:
                    method = coerce_match.group(1)
                    is_vuln = coerce_match.group(2).upper() == "VULNERABLE"
                    if is_vuln:
                        any_vuln = True
                        findings.append(FindingData(
                            title=f"Coerce: {method} is exploitable",
                            severity="high",
                            target=target,
                            detail=f"{method} coerce attack vector is available.",
                            raw_file=self.stdout_file,
                        ))
            if not any_vuln:
                findings.append(FindingData(
                    title=f"{vuln_name}: not vulnerable",
                    severity="info",
                    target=target,
                    detail="No coerce attack vectors found.",
                    raw_file=self.stdout_file,
                ))
            return

        # Single-CVE modules: ZeroLogon, PrintNightmare, SMBGhost.
        for line in lines:
            upper = line.upper()
            if "VULNERABLE" in upper and "NOT VULNERABLE" not in upper:
                findings.append(FindingData(
                    title=f"{vuln_name}: VULNERABLE",
                    severity=default_severity,
                    target=target,
                    detail=re.sub(r"^.*?\]\s*", "", line).strip(),
                    raw_file=self.stdout_file,
                ))
                return  # one finding per CVE is enough
            elif "NOT VULNERABLE" in upper:
                findings.append(FindingData(
                    title=f"{vuln_name}: not vulnerable",
                    severity="info",
                    target=target,
                    detail=re.sub(r"^.*?\]\s*", "", line).strip(),
                    raw_file=self.stdout_file,
                ))
                return


module = NetexecModule()
