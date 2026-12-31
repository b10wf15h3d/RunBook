"""Nuclei: template-based checks for misconfigurations, exposures and known vulnerabilities.

Safe defaults for client work:
- Out-of-band testing (interactsh) is off by default (-ni). When on, Nuclei sends data about the
  target to a third-party interactsh server, so only turn it on if the engagement allows that.
- Templates tagged dos, intrusive or fuzz are excluded by default.
- Templates tagged brute or default-login send real login attempts, so they're excluded too unless the tester
  chooses them and confirms.
- Update checks are disabled (-duc) so a scan never pauses to update. Update templates yourself
  between engagements with: nuclei -ut
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult, parse_timestamp

SEVERITIES = ("critical", "high", "medium", "low", "info")
TEMPLATES = {
    "default": [],
    "misconfig": ["-tags", "misconfig,exposure"],
    "cve": ["-tags", "cve"],
    "tech": ["-tags", "tech"],
    "auto": ["-as"],
}
SEVERITY_FILTER = {
    "all": [],
    "low": ["-s", "low,medium,high,critical,unknown"],
    "medium": ["-s", "medium,high,critical,unknown"],
}


INTRUSIVE_TAGS = "dos,intrusive,fuzz"
CREDENTIAL_TAGS = "brute,default-login"


def credentials_option() -> Option:
    """The same choice for Nuclei and Nuclei (network)."""
    return Option("credentials", "Credential checks", [
        Choice("exclude", "Leave out (brute, default-login)"),
        Choice("include", "Include (can lock accounts)"),
    ], default="exclude",
        help="Some templates try default or common credentials. They can lock accounts, so they're left out by default.")


def _as_list(value) -> list[str]:
    if not value:
        return []
    if isinstance(value, list):
        return [str(v) for v in value if v]
    return [str(value)]


class NucleiModule(Module):
    id = "nuclei"
    name = "Nuclei"
    description = "Template-based checks for misconfigurations, exposures and known CVEs."
    binary = "nuclei"
    target_type = "url"
    supports_proxy = True
    order = 35
    web_family = "vuln"
    apt_package = "nuclei"
    expected_flags = ("-u", "-tags", "-as", "-s", "-etags", "-rl", "-ni", "-proxy", "-duc", "-jle", "-H")
    auth_header_flag = "-H"

    def help_command(self) -> list[str]:
        return ["nuclei", "-h"]


    def options(self) -> list[Option]:
        return [
            Option("templates", "Templates", [
                Choice("default", "All default templates"),
                Choice("misconfig", "Misconfiguration and exposures"),
                Choice("cve", "Known CVEs"),
                Choice("tech", "Technology detection"),
                Choice("auto", "Automatic, based on detected tech (-as)"),
            ], default="default"),
            Option("severity", "Severities", [
                Choice("all", "All (info and above)"),
                Choice("low", "Low and above"),
                Choice("medium", "Medium and above"),
            ], default="all"),
            Option("rate", "Request rate", [
                Choice("10", "10 req/s"),
                Choice("50", "50 req/s"),
                Choice("150", "150 req/s (Nuclei default)"),
            ], default="10"),
            Option("intrusive", "Intrusive templates", [
                Choice("exclude", "Exclude dos, intrusive, fuzz"),
                Choice("include", "Include"),
            ], default="exclude"),
            credentials_option(),
            Option("oob", "Out-of-band (interactsh)", [
                Choice("off", "Off (-ni)"),
                Choice("on", "On: sends data to an interactsh server"),
            ], default="off"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        cmd = ["nuclei", "-u", target]
        cmd += TEMPLATES[opts["templates"]]
        cmd += SEVERITY_FILTER[opts["severity"]]
        # One list: -etags given twice isn't documented to add up.
        excluded = [INTRUSIVE_TAGS] * (opts["intrusive"] == "exclude") + [CREDENTIAL_TAGS] * (opts["credentials"] != "include")
        if excluded:
            cmd += ["-etags", ",".join(excluded)]
        cmd += ["-rl", opts["rate"]]
        if opts["oob"] == "off":
            cmd.append("-ni")
        if ctx.proxy:
            cmd += ["-proxy", ctx.proxy]
        cmd += ["-duc", "-jle", "nuclei.jsonl"]
        return cmd

    def confirmation(self, opts: dict[str, str]) -> str:
        if opts.get("credentials") != "include":
            return ""
        return ("Credential checks try default and common passwords on login pages. They can lock accounts. Only run them "
                "if your rules of engagement allow login attempts. Run them?")

    def version_command(self) -> list[str]:
        return ["nuclei", "-version"]

    def partial_reason(self, folder: Path) -> str:
        skipped = re.findall(r"Skipped (\S+) from target list as found unresponsive", self.console(folder))
        if skipped:
            hosts = list(dict.fromkeys(skipped))
            return (f"Nuclei gave up on {', '.join(hosts[:3])}" + (f" and {len(hosts) - 3} more" if len(hosts) > 3 else "")
                    + " after too many errors")
        return "the results file ends part way through a line" if self.cut_off(folder, "nuclei.jsonl") else ""

    def parse(self, folder: Path, target: str) -> ParseResult:
        path = folder / "nuclei.jsonl"
        text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
        if not text.strip():
            log = folder / "stdout.log"
            console = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
            if "No results found" in console:
                return ParseResult("ok", "Nuclei reported no matches")
            return ParseResult("empty", "No results file: the scan may not have completed. Check the raw output.")

        findings: list[FindingData] = []
        counts: dict[str, int] = {}
        bad_lines = 0
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                bad_lines += 1
                continue
            if not isinstance(item, dict) or "template-id" not in item or not isinstance(item.get("info", {}), dict):
                bad_lines += 1
                continue
            info = item.get("info", {})
            severity = str(info.get("severity", "unknown")).lower()
            severity = severity if severity in SEVERITIES else "unrated"
            counts[severity] = counts.get(severity, 0) + 1
            template = item["template-id"]
            name = info.get("name") or template
            matched = item.get("matched-at") or item.get("host") or target
            matcher = item.get("matcher-name")
            classification = info.get("classification") or {}

            detail = [f"Template: {template}" + (f" ({matcher})" if matcher else ""), f"Matched at: {matched}"]
            extracted = _as_list(item.get("extracted-results"))
            if extracted:
                detail.append("Extracted: " + ", ".join(extracted[:10]))
            for label, key in (("CVE", "cve-id"), ("CWE", "cwe-id"), ("CVSS", "cvss-score")):
                values = _as_list(classification.get(key))
                if values:
                    detail.append(f"{label}: {', '.join(values)}")
            if info.get("description"):
                detail.append(str(info["description"]).strip())
            refs = _as_list(info.get("reference"))
            if refs:
                detail.append("References:\n" + "\n".join(f"  {r}" for r in refs[:8]))
            findings.append(FindingData(
                title=f"{name}" + (f": {matcher}" if matcher else ""), severity=severity,
                target=str(matched), detail="\n".join(detail), raw_file="nuclei.jsonl",
                found_at=parse_timestamp(item.get("timestamp")),
            ))

        if not findings:
            raise ParseError("nuclei.jsonl does not contain Nuclei JSONL results")
        order = ["critical", "high", "medium", "low", "unrated", "info"]
        summary = ", ".join(f"{counts[s]} {s}" for s in order if counts.get(s))
        if bad_lines:
            summary += f" ({bad_lines} unreadable line(s): check raw output)"
        # A line that can't be read could have been the critical one, so this isn't a full result.
        return ParseResult("partial" if bad_lines else "ok", summary, findings)


module = NucleiModule()
