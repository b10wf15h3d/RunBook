"""ssh-audit: SSH server configuration (key exchange, host keys, ciphers, MACs) and known weaknesses.

Offered the SSH services Nmap identified (service name "ssh"), one host:port at a time.

ssh-audit has no option to write its results to a file, so RunBook saves its raw terminal output,
untouched, as ssh-audit.out, and reads the JSON (-j) from there.

Exit codes (ssh-audit's exitcodes.py): 0 no issues, 2 warnings, 3 failures: all completed audits.
1 is a connection error. Anything else is an unexpected error.

Findings are grouped by ssh-audit's note, with the algorithms it applies to, so one weakness such
as "using broken SHA-1 hash algorithm" is one finding rather than one per algorithm.
- ssh-audit "fail" notes are *unrated*, for you to rate. "warn" notes are *info*.
- CVEs (only reported by older ssh-audit versions) are rated from their CVSS v2 score.
- Additional notes (such as Terrapin and DHEat) are listed; the DHEat throttling warning is *unrated*.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
CATEGORIES = (("kex", "key exchange"), ("key", "host key"), ("enc", "cipher"), ("mac", "MAC"))


def cvss2_severity(score) -> str:
    """CVSS v2 qualitative bands: 0-3.9 low, 4.0-6.9 medium, 7.0-10.0 high."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "unrated"
    return "high" if value >= 7 else "medium" if value >= 4 else "low"


class SshAuditModule(Module):
    id = "ssh-audit"
    name = "ssh-audit"
    description = "SSH server configuration: key exchange, host keys, ciphers and MACs."
    binary = "ssh-audit"
    apt_package = "ssh-audit"
    target_type = "service"
    group = "infra"
    service_names = ("ssh",)
    service_label = "SSH"
    family = "remote"
    ok_exit_codes = (0, 2, 3)
    order = 40
    stdout_file = "ssh-audit.out"
    expected_flags = ("-j", "-p", "-t", "--skip-rate-test")
    version_pattern = r"ssh-audit v\d"

    def options(self) -> list[Option]:
        return [
            Option("rate", "Connection rate test", [
                Choice("run", "Run (opens many connections quickly to check DHEat throttling)"),
                Choice("skip", "Skip (--skip-rate-test)"),
            ], default="run", production_default="skip",
               help="ssh-audit's default rate test briefly opens many connections. It's skipped by default "
                    "on production targets."),
            Option("timeout", "Timeout", [
                Choice("5", "5 seconds (default)"),
                Choice("15", "15 seconds"),
                Choice("30", "30 seconds"),
            ], default="5"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("ssh-audit needs a host:port service target")
        cmd = ["ssh-audit", "-j", "-t", opts["timeout"]]
        if opts["rate"] == "skip":
            cmd.append("--skip-rate-test")
        return cmd + ["-p", str(t.port), t.host]

    def version_command(self) -> list[str]:
        return ["ssh-audit", "-h"]   # the version is in the help text's banner line

    def help_command(self) -> list[str]:
        return ["ssh-audit", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        text = ANSI_RE.sub("", self.read_text(folder, self.stdout_file))
        start = text.find("{")
        if start < 0:
            error = next((line.strip() for line in text.splitlines() if "[exception]" in line or "error" in line.lower()),
                         "")
            if error:
                return ParseResult("empty", f"ssh-audit couldn't audit the target: {error}")
            if not text.strip():
                return ParseResult("empty", "No results: ssh-audit printed nothing. Check the raw output.")
            raise ParseError("ssh-audit.out contains no JSON results")
        try:
            data, _ = json.JSONDecoder().raw_decode(text[start:])
        except json.JSONDecodeError as exc:
            raise ParseError(f"ssh-audit's JSON output is incomplete ({exc}). The audit may not have finished.") from exc
        if not isinstance(data, dict) or not isinstance(data.get("kex"), list) or "banner" not in data:
            raise ParseError("ssh-audit.out isn't ssh-audit's JSON output")

        banner = data.get("banner") or {}
        software = banner.get("software") or banner.get("raw") or "unknown software"
        # Group by (level, note): which algorithms each note applies to.
        grouped: dict[tuple[str, str], list[str]] = {}
        for key, label in CATEGORIES:
            for alg in data.get(key) or []:
                if not isinstance(alg, dict) or "algorithm" not in alg:
                    raise ParseError(f"unexpected structure in ssh-audit's '{key}' list")
                name = alg["algorithm"] + (f" ({alg['keysize']}-bit)" if alg.get("keysize") else "")
                for level in ("fail", "warn"):
                    for note in (alg.get("notes") or {}).get(level) or []:
                        grouped.setdefault((level, str(note)), []).append(f"{label}: {name}")

        findings: list[FindingData] = []
        for (level, note), algs in sorted(grouped.items(), key=lambda kv: (kv[0][0] != "fail", kv[0][1])):
            findings.append(FindingData(
                title=f"ssh-audit {level.upper()}: {note}", severity="unrated" if level == "fail" else "info",
                target=target, raw_file=self.stdout_file,
                detail=f"{len(algs)} algorithm(s) offered by the server:\n" + "\n".join(f"  {a}" for a in algs)))
        cves = data.get("cves") or []
        for cve in cves:
            if not isinstance(cve, dict):
                continue
            findings.append(FindingData(
                title=f"{cve.get('name', 'CVE')}: {software}", severity=cvss2_severity(cve.get("cvssv2")),
                target=target, raw_file=self.stdout_file,
                detail=f"CVSS v2: {cve.get('cvssv2', 'unknown')}\n{cve.get('description', '')}".strip()))
        for note in data.get("additional_notes") or []:
            note = str(note)
            throttling = "connection throttling" in note.lower()
            findings.append(FindingData(
                title=("ssh-audit: possible DHEat exposure (CVE-2002-20001), weak connection throttling"
                       if throttling else f"ssh-audit note: {note[:120]}{'...' if len(note) > 120 else ''}"),
                severity="unrated" if throttling else "info", target=target, detail=note, raw_file=self.stdout_file))
        fingerprints = "\n".join(f"  {f.get('hostkey')} {f.get('hash_alg')} {f.get('hash')}"
                                 for f in data.get("fingerprints") or [] if isinstance(f, dict))
        findings.append(FindingData(
            title=f"SSH server: {software}", severity="info", target=target, raw_file=self.stdout_file,
            detail=f"Banner: {banner.get('raw', '')}\nCompression: {', '.join(data.get('compression') or []) or 'none'}"
                   + (f"\nHost key fingerprints:\n{fingerprints}" if fingerprints else "")))

        fails = sum(1 for (level, _) in grouped if level == "fail")
        warns = sum(1 for (level, _) in grouped if level == "warn")
        summary = f"{software}: {fails} fail and {warns} warn note(s)"
        if cves:
            summary += f", {len(cves)} CVE(s)"
        return ParseResult("ok", summary, findings)


module = SshAuditModule()
