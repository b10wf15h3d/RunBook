"""Katana: crawls a web app to map its endpoints, parameters, forms and JavaScript files.

Scope: a crawler follows links, so every crawl is restricted to the selected target with
-cs (same scheme, host, port and path prefix) as well as -fs fqdn. Links elsewhere, even
to other in-scope hosts, are not followed. Forms are never auto-filled or submitted.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.feroxbuster import SENSITIVE

MAX_LISTED = 500


def crawl_scope_regex(target: str) -> str:
    """Regex matching the target URL and anything beneath it (RE2-compatible)."""
    return "^" + re.escape(target.rstrip("/")) + r"(/|\?|#|$)"


class KatanaModule(Module):
    id = "katana"
    name = "Katana"
    description = "Crawls the app to map endpoints, parameters, forms and JavaScript files."
    binary = "katana"
    target_type = "url"
    supports_proxy = True
    order = 15
    web_family = "crawl"
    apt_package = "katana"
    expected_flags = ("-u", "-d", "-fs", "-cs", "-jc", "-kf", "-hl", "-rl", "-ct", "-proxy", "-duc", "-j", "-o", "-H",
                      "-cos")
    auth_header_flag = "-H"
    excludes_paths = True

    def help_command(self) -> list[str]:
        return ["katana", "-h"]


    def options(self) -> list[Option]:
        return [
            Option("depth", "Crawl depth", [
                Choice("3", "3"),
                Choice("5", "5"),
            ], default="3"),
            Option("js", "JavaScript parsing", [
                Choice("on", "Find endpoints in JS files (-jc)"),
                Choice("off", "Off"),
            ], default="on"),
            Option("known", "Known files", [
                Choice("on", "robots.txt and sitemap.xml (-kf)"),
                Choice("off", "Off"),
            ], default="on"),
            Option("mode", "Crawl mode", [
                Choice("standard", "Standard"),
                Choice("headless", "Headless browser (-hl, needs Chromium)"),
            ], default="standard"),
            Option("rate", "Request rate", [
                Choice("10", "10 req/s"),
                Choice("50", "50 req/s"),
                Choice("150", "150 req/s (Katana default)"),
            ], default="10"),
            Option("duration", "Time limit", [
                Choice("10m", "10 minutes"),
                Choice("30m", "30 minutes"),
                Choice("1h", "1 hour"),
            ], default="30m"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        cmd = ["katana", "-u", target, "-d", opts["depth"],
               "-fs", "fqdn", "-cs", crawl_scope_regex(target)]
        if opts["js"] == "on":
            cmd.append("-jc")
        if opts["known"] == "on":
            cmd += ["-kf", "all"]         # robots.txt and sitemap.xml. Katana 1.8 refuses the two names as a list
        if opts["mode"] == "headless":
            cmd.append("-hl")
        cmd += ["-rl", opts["rate"], "-ct", opts["duration"]]
        if ctx.proxy:
            cmd += ["-proxy", ctx.proxy]
        cmd += ["-duc", "-j", "-o", "katana.jsonl"]
        return cmd

    def version_command(self) -> list[str]:
        return ["katana", "-version"]

    def partial_reason(self, folder: Path) -> str:
        """Katana doesn't say when it stops at its time limit (-ct), so go by how long it ran."""
        command = folder / "command.txt"
        limit = re.search(r" -ct (\d+)([smh])", command.read_text(errors="replace")) if command.exists() else None
        ran = self.run_seconds(folder)
        if limit and ran is not None and ran >= int(limit[1]) * {"s": 1, "m": 60, "h": 3600}[limit[2]]:
            return "Katana reached its time limit before finishing the crawl"
        return "the results file ends part way through a line" if self.cut_off(folder, "katana.jsonl") else ""

    def parse(self, folder: Path, target: str) -> ParseResult:
        path = folder / "katana.jsonl"
        text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
        if not text.strip():
            return ParseResult("empty", "No endpoints found: the target may be unreachable. Check the raw output.")

        endpoints: dict[str, tuple[str, str]] = {}      # url -> (method, status)
        params: dict[str, set[str]] = defaultdict(set)  # path -> parameter names
        forms: set[str] = set()
        scripts: set[str] = set()
        bad_lines = 0
        failed: list[str] = []      # requests that got no response: not endpoints
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                bad_lines += 1
                continue
            request = item.get("request") if isinstance(item, dict) else None
            if not isinstance(request, dict) or not request.get("endpoint"):
                bad_lines += 1
                continue
            url = str(request["endpoint"])
            method = str(request.get("method") or "GET").upper()
            response = item.get("response") if isinstance(item.get("response"), dict) else {}
            if item.get("error") and not response.get("status_code"):
                failed.append(f"{url}: {item['error']}")
                continue
            status = str(response.get("status_code", "")) or "-"
            endpoints.setdefault(url, (method, status))
            parts = urlsplit(url)
            for name, _ in parse_qsl(parts.query, keep_blank_values=True):
                params[f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"].add(name)
            if request.get("tag") == "form" or method == "POST":
                forms.add(f"{method} {url}")
            if parts.path.lower().endswith((".js", ".mjs")):
                scripts.add(url)

        if not endpoints:
            if failed:
                return ParseResult("empty", f"No endpoints answered: {len(failed)} request(s) failed, for example "
                                   f"{failed[0][:200]}. Check the raw output.")
            raise ParseError("katana.jsonl does not contain Katana JSONL results")

        listing = [f"{method:<6} {status:>4}  {url}" for url, (method, status) in sorted(endpoints.items())]
        findings = [FindingData(
            title=f"{len(endpoints)} endpoint(s) discovered", severity="info", target=target,
            detail="\n".join(listing[:MAX_LISTED]) + ("\n…" if len(listing) > MAX_LISTED else ""),
            raw_file="katana.jsonl",
        )]
        if params:
            lines = [f"{p}  ?{', '.join(sorted(names))}" for p, names in sorted(params.items())]
            findings.append(FindingData(
                title=f"{len(params)} URL(s) with parameters: candidates for manual testing",
                severity="info", target=target, detail="\n".join(lines[:MAX_LISTED]), raw_file="katana.jsonl",
            ))
        if forms:
            findings.append(FindingData(
                title=f"{len(forms)} form(s) found", severity="info", target=target,
                detail="\n".join(sorted(forms)[:MAX_LISTED]), raw_file="katana.jsonl",
            ))
        if scripts:
            findings.append(FindingData(
                title=f"{len(scripts)} JavaScript file(s)", severity="info", target=target,
                detail="\n".join(sorted(scripts)[:MAX_LISTED]), raw_file="katana.jsonl",
            ))
        sensitive = 0
        for url in sorted(endpoints):
            path_part = urlsplit(url).path or "/"
            if SENSITIVE.search(path_part):
                sensitive += 1
                method, status = endpoints[url]
                findings.append(FindingData(
                    title=f"Potentially sensitive path: {path_part}", severity="unrated", target=target,
                    detail=f"{method} {url} · HTTP {status}", raw_file="katana.jsonl",
                ))

        summary = (f"{len(endpoints)} endpoint(s), {len(params)} with parameters, {len(forms)} form(s), "
                   f"{len(scripts)} JS file(s), {sensitive} potentially sensitive")
        if failed:
            summary += f", {len(failed)} request(s) failed"
        if bad_lines:
            summary += f" ({bad_lines} unreadable line(s): check raw output)"
        return ParseResult("partial" if bad_lines else "ok", summary, findings)

    def exclude_args(self, target: str, paths: list[str]) -> list[str]:
        """-cos: don't crawl URLs matching this regex (the profile's never-request paths on this site)."""
        return ["-cos", self.site_paths_regex(target, paths)] if paths else []


module = KatanaModule()
