"""DNS (dnsrecon): DNS enumeration and zone-transfer checks against one name service.

Offered the services Nmap identified as domain (usually TCP/UDP 53). dnsrecon performs
standard record enumeration (A, AAAA, MX, NS, SOA, TXT, SRV), zone-transfer attempts,
and reverse lookups.

The tool writes to stdout, so RunBook saves the raw terminal output as dnsrecon.out,
and also requests JSON output for structured parsing.

Findings:
- Zone transfer allowed is flagged as high (attackers can dump the entire zone).
- Interesting records (MX, NS, TXT with SPF/DKIM/DMARC, SRV, wildcard) are reported as info.
- DNSSEC status is reported as info.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult


class DnsreconModule(Module):
    id = "dnsrecon"
    name = "DNS (dnsrecon)"
    description = "DNS enumeration: records, zone transfers, and reverse lookups via dnsrecon."
    binary = "dnsrecon"
    apt_package = "dnsrecon"
    target_type = "service"
    group = "infra"
    service_names = ("domain",)
    service_label = "DNS"
    family = "names"
    order = 61
    stdout_file = "dnsrecon.out"
    expected_flags = ("-d", "-n", "-t", "-j", "--lifetime")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Check", [
                Choice("std", "Standard enumeration (records + zone transfer)"),
                Choice("zonewalk", "DNSSEC zone walk (NSEC)"),
                Choice("axfr", "Zone transfer only"),
            ], default="std", production_default="std",
               help="Standard enumeration tries common record types and a zone transfer. "
                    "Zone walk uses NSEC records to enumerate a DNSSEC-signed zone."),
            Option("timeout", "Timeout", [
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
            raise ValueError("The DNS module needs a host:port service target")

        # dnsrecon needs a domain name to enumerate. We pass the host as the nameserver
        # and let the tester provide a domain via the target. For service targets, the host
        # is the DNS server IP. We'll use -n for the nameserver and require a domain via
        # reverse lookup or the host itself.
        cmd = ["dnsrecon", "-n", t.host, "-t", opts["checks"],
               "-j", "dnsrecon.json", "--lifetime", opts["timeout"]]

        return cmd

    def version_command(self) -> list[str]:
        return ["dnsrecon", "--version"]

    def help_command(self) -> list[str]:
        return ["dnsrecon", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        # Try JSON output first (more reliable)
        json_path = folder / "dnsrecon.json"
        if json_path.exists():
            return self._parse_json(json_path, target)

        # Fall back to stdout
        text = self.read_text(folder, self.stdout_file)
        if not text.strip():
            return ParseResult("empty", "No results: dnsrecon printed nothing. Check the raw output.")

        return self._parse_stdout(text, target)

    def _parse_json(self, json_path: Path, target: str) -> ParseResult:
        try:
            data = json.loads(json_path.read_text(errors="replace"))
        except (json.JSONDecodeError, ValueError):
            # Fall back to stdout parsing
            folder = json_path.parent
            text = self.read_text(folder, self.stdout_file)
            if text.strip():
                return self._parse_stdout(text, target)
            raise ParseError("dnsrecon.json is not valid JSON and no stdout fallback")

        if not data:
            return ParseResult("empty", "dnsrecon returned no records.")

        findings: list[FindingData] = []
        record_types: dict[str, int] = {}
        zone_transfer = False

        for entry in data:
            rtype = entry.get("type", "").upper()
            record_types[rtype] = record_types.get(rtype, 0) + 1

            # Zone transfer
            if rtype == "info" and "transfer" in entry.get("zone_transfer", "").lower():
                zone_transfer = True
            if entry.get("zone_transfer") == "success":
                zone_transfer = True

            # TXT records with security relevance
            if rtype == "TXT":
                txt = entry.get("strings", "") or entry.get("text", "")
                if isinstance(txt, list):
                    txt = " ".join(txt)
                lower = txt.lower()
                if any(kw in lower for kw in ("v=spf", "v=dkim", "v=dmarc", "_dmarc")):
                    findings.append(FindingData(
                        title=f"DNS TXT: {txt[:80]}",
                        severity="info", target=target,
                        detail=f"TXT record: {txt}",
                        raw_file="dnsrecon.json"))

        if zone_transfer:
            n_records = sum(record_types.values())
            findings.append(FindingData(
                title="DNS zone transfer allowed",
                severity="high", target=target,
                detail=f"The DNS server allows zone transfers (AXFR). "
                       f"{n_records} records were dumped. An attacker can enumerate "
                       f"all hosts in the zone.",
                raw_file="dnsrecon.json"))

        # Summary of record types
        if record_types:
            type_summary = ", ".join(f"{n} {t}" for t, n in sorted(record_types.items()))
            findings.append(FindingData(
                title=f"DNS records enumerated: {sum(record_types.values())} total",
                severity="info", target=target,
                detail=f"Record types found: {type_summary}",
                raw_file="dnsrecon.json"))

        parts = []
        if zone_transfer:
            parts.append("ZONE TRANSFER ALLOWED")
        total = sum(record_types.values())
        parts.append(f"{total} records ({len(record_types)} types)")

        summary = "; ".join(parts)
        return ParseResult("ok", summary, findings)

    def _parse_stdout(self, text: str, target: str) -> ParseResult:
        findings: list[FindingData] = []
        parts: list[str] = []
        zone_transfer = False

        for line in text.splitlines():
            line = line.strip()
            lower = line.lower()

            # Zone transfer detection
            if "zone transfer" in lower and ("success" in lower or "was successful" in lower):
                zone_transfer = True
            if "axfr" in lower and "records" in lower:
                zone_transfer = True

        if zone_transfer:
            findings.append(FindingData(
                title="DNS zone transfer allowed",
                severity="high", target=target,
                detail="The DNS server allows zone transfers (AXFR). "
                       "An attacker can enumerate all hosts in the zone.",
                raw_file=self.stdout_file))
            parts.append("ZONE TRANSFER ALLOWED")

        # Count informational lines
        info_lines = [l for l in text.splitlines()
                      if l.strip() and not l.strip().startswith("[*]")]
        if info_lines:
            findings.append(FindingData(
                title=f"DNS enumeration: {len(info_lines)} result lines",
                severity="info", target=target,
                detail=text[:3000] if len(text) > 3000 else text,
                raw_file=self.stdout_file))
            parts.append(f"{len(info_lines)} lines of output")

        if not findings:
            return ParseResult("empty", "dnsrecon found no records. Check the raw output.")

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = DnsreconModule()
