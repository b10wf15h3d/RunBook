"""DNS (dnsrecon): what one name server says about a domain in scope.

Offered the services Nmap or Nmap UDP identified as domain, on port 53 (dnsrecon can't use another port).
The domain is one of the hostnames in scope, chosen in the panel.

- Records and zone walk use dnsrecon. Its recursion and version checks are off, because they query every
  name server the domain lists, and those may be out of scope. (Nmap's default scripts check recursion.)
- Zone transfer uses dig, for the same reason: dnsrecon tries every listed name server, dig only this one.

Both write to stdout, which RunBook saves as dnsrecon.out. dnsrecon also writes dnsrecon.json.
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
    description = "A domain's records on this name server, and whether it allows zone transfers."
    binary = "dnsrecon"
    apt_package = "dnsrecon"
    target_type = "service"
    group = "infra"
    service_names = ("domain",)
    service_label = "DNS"
    protocols = ("tcp", "udp")
    needs_domain = True
    family = "names"
    order = 61
    stdout_file = "dnsrecon.out"
    expected_flags = ("-d", "-n", "-t", "-j", "--lifetime", "--disable_check_recursion", "--disable_check_bindversion")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Check", [
                Choice("std", "Records: SOA, NS, A, MX, TXT and SRV"),
                Choice("zonewalk", "DNSSEC zone walk (NSEC)"),
                Choice("axfr", "Zone transfer (dig AXFR)"),
            ], default="std",
               help="Run the zone transfer check too: it's quick, and records don't include it. "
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

        if opts["checks"] == "axfr":
            return ["dig", f"@{t.host}", "+nocmd", f"+time={opts['timeout']}", "+tries=1", opts["domain"], "AXFR"]
        return ["dnsrecon", "-d", opts["domain"], "-n", t.host, "-t", opts["checks"], "--disable_check_recursion",
                "--disable_check_bindversion", "-j", "dnsrecon.json", "--lifetime", opts["timeout"]]

    def accepts_target(self, target: str) -> bool:
        return target.endswith(":53")

    def command_targets(self, command: list[str]) -> list[str]:
        """The domain, so a queued job is refused if it has left the scope."""
        return [command[-2] if command[0] == "dig" else command[command.index("-d") + 1]]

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
        if "AXFR" in self.read_text(folder, "command.txt"):
            return self._parse_axfr(text, target)

        return self._parse_stdout(text, target)

    def _parse_axfr(self, text: str, target: str) -> ParseResult:
        lower = text.lower()
        records = [l for l in text.splitlines() if l.strip() and not l.startswith(";") and len(l.split()) >= 5]
        if records:
            return ParseResult("ok", f"ZONE TRANSFER ALLOWED: {len(records)} records", [FindingData(
                title="DNS zone transfer allowed", severity="high", target=target,
                detail=f"The server gave a full copy of the zone ({len(records)} records) to anyone who asks, which "
                       "lists every host in it.\n" + "\n".join(records[:200]), raw_file=self.stdout_file)])
        if "transfer failed" in lower:
            return ParseResult("ok", "Zone transfer refused")
        if any(w in lower for w in ("timed out", "no servers could be reached", "connection refused", "network unreachable",
                                    "communications error", "end of file")):
            return ParseResult("empty", "The server couldn't be reached over TCP, which zone transfers use. "
                               "Nothing was tested.")
        raise ParseError("dig's zone transfer output has no records and no result")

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
        zone_transfer, total = False, 0

        for entry in data:
            if not isinstance(entry, dict):
                continue
            rtype = str(entry.get("type", "")).upper()
            if rtype in ("SCANINFO", "INFO", ""):     # about the scan, not records
                zone_transfer = zone_transfer or entry.get("zone_transfer") == "success"
                continue
            total += 1
            record_types[rtype] = record_types.get(rtype, 0) + 1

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

        if not record_types:
            return ParseResult("empty", "dnsrecon found no records for the domain on this server.")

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
