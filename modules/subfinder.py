"""subfinder (ProjectDiscovery): passive subdomain enumeration for a domain.

Offered on host targets — domains and IPs (though it's most useful on domains). It queries public
sources (certificate transparency logs, search engines, DNS datasets, web archives) and returns
subdomains without actively touching the target.

subfinder writes one subdomain per line to its output file. The module reports the total count and
lists the subdomains as a single info finding. On infrastructure engagements, discovered subdomains
help plan the attack surface; on web tests, they reveal related hosts.

This is passive reconnaissance: it doesn't send traffic to the target, so there's no rate-limit
or timing option.
"""
from __future__ import annotations

import re
from pathlib import Path

from modules.base import Choice, Context, FindingData, Module, Option, ParseResult


class SubfinderModule(Module):
    id = "subfinder"
    name = "subfinder"
    description = "Passive subdomain enumeration from public sources (CT logs, DNS datasets, search engines)."
    binary = "subfinder"
    apt_package = "subfinder"
    target_type = "host"
    group = "discovery"
    order = 15
    expected_flags = ("-d", "-o", "-all", "-nc")

    def options(self) -> list[Option]:
        return [
            Option("sources", "Sources", [
                Choice("default", "Default sources"),
                Choice("all", "All sources (-all, slower but more thorough)"),
            ], default="default"),
            Option("recursive", "Recursion-capable sources only", [
                Choice("off", "Off: use every source chosen above"),
                Choice("on", "On (-recursive): fewer sources, so usually fewer results"),
            ], default="off",
               help="-recursive doesn't search again inside each subdomain found. It limits Subfinder to the "
                    "sources that can look below a subdomain, which helps when the target is itself one."),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        cmd = ["subfinder", "-d", target, "-o", "subdomains.txt", "-nc"]
        if opts["sources"] == "all":
            cmd.append("-all")
        if opts["recursive"] == "on":
            cmd.append("-recursive")
        return cmd

    def version_command(self) -> list[str]:
        return ["subfinder", "-version"]

    def help_command(self) -> list[str]:
        return ["subfinder", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        path = folder / "subdomains.txt"
        if not path.exists():
            # Check stdout for errors
            stdout = folder / "stdout.log"
            if stdout.exists():
                text = stdout.read_text(encoding="utf-8", errors="replace").strip()
                if "no results found" in text.lower():
                    return ParseResult("ok", f"No subdomains found for {target}",
                                       [FindingData(f"No subdomains found for {target}", "info",
                                                    target, "subfinder returned no results.",
                                                    "stdout.log")])
            return ParseResult("empty", "No results: subfinder didn't write an output file. "
                               "Check the raw output.")

        text = path.read_text(encoding="utf-8", errors="replace").strip()
        # One source failing is normal. If nothing was found, though, that may be why.
        failed = sorted(set(re.findall(r"error with source (\S+?):", self.console(folder))))
        if not text and failed:
            return ParseResult("empty", f"Nothing found, but {len(failed)} source(s) failed ({', '.join(failed[:8])}), "
                               "so there may be subdomains subfinder couldn't look up. Check the raw output.")
        if not text:
            return ParseResult("ok", f"No subdomains found for {target}",
                               [FindingData(f"No subdomains found for {target}", "info",
                                            target, "subfinder returned no results.",
                                            "subdomains.txt")])

        subdomains = sorted(set(line.strip() for line in text.splitlines() if line.strip()))
        if not subdomains:
            return ParseResult("ok", f"No subdomains found for {target}",
                               [FindingData(f"No subdomains found for {target}", "info",
                                            target, "subfinder returned no results.",
                                            "subdomains.txt")])

        # Build the listing, capped at a sensible preview length
        cap = 200
        listing = "\n".join(f"  {s}" for s in subdomains[:cap])
        if len(subdomains) > cap:
            listing += f"\n  ... ({len(subdomains) - cap} more, see subdomains.txt)"

        findings = [FindingData(
            title=f"{len(subdomains)} subdomain(s) found for {target}",
            severity="info", target=target,
            detail=f"Passive subdomain enumeration discovered {len(subdomains)} unique subdomain(s):\n{listing}",
            raw_file="subdomains.txt")]

        # Flag wildcard DNS if many subdomains resolve to the same thing (heuristic)
        # Not checking here since subfinder doesn't resolve — just enumerate

        return ParseResult("ok", f"{len(subdomains)} subdomain(s) found"
                           + (f" ({len(failed)} source(s) failed)" if failed else ""), findings)


module = SubfinderModule()
