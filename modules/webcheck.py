"""Web checks: RunBook's own checks for cookie flags, CORS, HTTP methods, the HTTP to HTTPS redirect,
Host header handling and security.txt.

The tool is tools/runbook_webcheck.py, run as bin/runbook-webcheck (RunBook adds bin/ to its PATH). It
uses only Python's standard library, so there's nothing to install. It writes its results to
webcheck.json and every request and response to webcheck-requests.txt, the evidence for each finding.

It only requests URLs on the target's scheme, host and port beneath the target's path, plus, for the
redirect check, the http:// version of the site, which is only passed (--http-url) when it is in scope.
That URL is checked against scope and the engagement dates again when the job starts (command_targets).

Pages: with a finished Katana crawl that covers the target, the GET endpoints it found beneath the target
are checked too (no query strings, static files or paths that look like they log out).
"""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

ALL_CHECKS = ("cookies", "cors", "methods", "redirect", "securitytxt")
CHECK_LABELS = {"cookies": "cookies", "cors": "CORS", "methods": "HTTP methods", "redirect": "HTTP to HTTPS redirect",
                "hostheader": "Host header", "securitytxt": "security.txt", "page": "page"}
MAX_PAGES = {"katana25": "25", "katana100": "100"}
# Paths never requested, so checking the pages Katana found can't log a session out.
DEFAULT_EXCLUDE = "/logout,/logoff,/signout,/sign-out,/log-out"


def http_counterpart(target: str) -> str:
    """The http:// version of an https:// target's site: http://host on port 80."""
    parts = urlsplit(target)
    host = parts.hostname or ""
    return f"http://{'[' + host + ']' if ':' in host else host}"


class WebcheckModule(Module):
    id = "webcheck"
    name = "Web checks"
    description = ("RunBook's own checks for cookie flags, CORS, HTTP methods, HTTP to HTTPS redirects, Host header "
                   "handling and security.txt. Built in, so there's nothing to install.")
    binary = "runbook-webcheck"
    target_type = "url"
    supports_proxy = True
    wants_crawl = True
    auth_header_flag = "-H"
    excludes_paths = True
    order = 21
    web_family = "headers"
    expected_flags = ("--url", "--checks", "--pages-file", "--max-pages", "--http-url", "--cors-origins", "--exclude",
                      "--rate", "--proxy", "--json", "--log")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "All: cookies, CORS, methods, redirect, security.txt"),
                Choice("cookies", "Cookies only"),
                Choice("cors", "CORS only"),
                Choice("methods", "HTTP methods only (OPTIONS, TRACE)"),
                Choice("redirect", "HTTP to HTTPS redirect only"),
            ], default="all"),
            Option("pages", "Pages", [
                Choice("katana25", "The target, plus up to 25 endpoints Katana found"),
                Choice("katana100", "The target, plus up to 100 endpoints Katana found"),
                Choice("target", "The target page only"),
            ], default="katana25",
                help="GET endpoints from the latest Katana crawl that covers this target, beneath it, without query "
                     "strings, static files or logout paths"),
            Option("cors", "CORS test origins", [
                Choice("all", "5 origins: arbitrary, null, starts with the site, ends with it, http://"),
                Choice("arbitrary", "Arbitrary origin only"),
            ], default="all"),
            Option("hostheader", "Host header test", [
                Choice("off", "Off"),
                Choice("on", "On: sends Host and X-Forwarded-Host: runbook-…-check.invalid"),
            ], default="off"),
            Option("rate", "Request rate", [
                Choice("2", "2 req/s"),
                Choice("5", "5 req/s"),
                Choice("10", "10 req/s"),
            ], default="2"),
        ]

    def checks(self, opts: dict[str, str]) -> list[str]:
        chosen = list(ALL_CHECKS) if opts["checks"] == "all" else [opts["checks"]]
        if opts["hostheader"] == "on":
            chosen.append("hostheader")
        return chosen

    def redirect_url(self, target: str, opts: dict[str, str], ctx: Context) -> str:
        """The http:// URL for the redirect check, if the check runs and that URL is in scope."""
        if "redirect" not in self.checks(opts) or not target.startswith("https://"):
            return ""
        url = http_counterpart(target)
        return url if ctx.allowed(url) else ""

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        checks = self.checks(opts)
        cmd = ["runbook-webcheck", "--url", target, "--checks", ",".join(checks)]
        if opts["pages"] in MAX_PAGES and ctx.crawl_file:
            exclude = list(dict.fromkeys(DEFAULT_EXCLUDE.split(",") + ["/" + p.strip("/") for p in ctx.exclude_paths]))
            cmd += ["--pages-file", ctx.crawl_file, "--max-pages", MAX_PAGES[opts["pages"]], "--exclude", ",".join(exclude)]
        if "cors" in checks:
            cmd += ["--cors-origins", opts["cors"]]
        http_url = self.redirect_url(target, opts, ctx)
        if http_url:
            cmd += ["--http-url", http_url]
        if ctx.proxy:
            cmd += ["--proxy", ctx.proxy]
        return cmd + ["--rate", opts["rate"], "--json", "webcheck.json", "--log", "webcheck-requests.txt"]

    def command_targets(self, command: list[str]) -> list[str]:
        """The http:// URL the redirect check requests, which isn't the job's target."""
        return [command[i + 1] for i, part in enumerate(command[:-1]) if part == "--http-url"]

    def notes(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        checks = self.checks(opts)
        notes = []
        if opts["pages"] in MAX_PAGES:
            if ctx.crawl_file:
                notes.append(f"Also checks up to {MAX_PAGES[opts['pages']]} GET endpoints from Katana job "
                             f"#{ctx.crawl_job} beneath this target. Query strings, static files and logout paths are "
                             "left out.")
            else:
                notes.append("No finished Katana crawl covers this target yet, so only the target page is checked. "
                             "Run Katana on it first to check the endpoints it finds too.")
        if "redirect" in checks and target.startswith("https://") and not self.redirect_url(target, opts, ctx):
            notes.append(f"{http_counterpart(target)} isn't in scope, so the HTTP to HTTPS redirect check is skipped. "
                         "Add the hostname to scope to include it.")
        if "securitytxt" in checks and urlsplit(target).path not in ("", "/"):
            notes.append("security.txt is only checked when the target is the site root.")
        return notes

    def version_command(self) -> list[str]:
        return ["runbook-webcheck", "--version"]

    def help_command(self) -> list[str]:
        return ["runbook-webcheck", "--help"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            data = json.loads(self.read_text(folder, "webcheck.json"))
        except json.JSONDecodeError as exc:
            raise ParseError(f"webcheck.json is not valid JSON ({exc})") from exc
        if not isinstance(data, dict) or data.get("tool") != "runbook-webcheck" or "status" not in data:
            raise ParseError("webcheck.json isn't runbook-webcheck output")
        if data["status"] == "unreachable":
            return ParseResult("empty", f"Couldn't reach the target ({data.get('error') or 'no response'}). "
                                        "Nothing was checked.")
        if data["status"] == "blocked":
            return ParseResult("empty", f"The target answered {data.get('target_status')}, an error or a block rather than "
                                        "the page, so nothing was checked.")
        if data["status"] != "completed":
            raise ParseError(f"webcheck.json says the run didn't complete (status {data['status']!r})")
        try:
            issues, inconclusive = list(data["issues"]), list(data["inconclusive"])
            skipped, passed = list(data.get("skipped", [])), list(data.get("passed", []))
            pages, requests = len(data.get("pages") or []), int(data.get("requests") or 0)
        except (KeyError, TypeError, ValueError) as exc:
            raise ParseError(f"webcheck.json is missing a field ({exc})") from exc

        findings = []
        for issue in issues:
            if not isinstance(issue, dict) or not issue.get("title"):
                raise ParseError("webcheck.json has an issue without a title")
            numbers = ", ".join(f"#{n}" for n in issue.get("requests") or [])
            detail = str(issue.get("detail") or "")
            if numbers:
                detail += f"\n\nEvidence: webcheck-requests.txt, request{'s' if ',' in numbers else ''} {numbers}"
            severity = issue.get("severity") if issue.get("severity") in ("unrated", "info") else "unrated"
            findings.append(FindingData(str(issue["title"]), severity, str(issue.get("url") or target), detail,
                                        "webcheck-requests.txt"))
        by_check: dict[str, list[dict]] = {}
        for item in inconclusive:
            by_check.setdefault(str(item.get("check", "?")), []).append(item)
        for check, items in by_check.items():
            label = CHECK_LABELS.get(check, check)
            lines = [f"{i.get('url', '')}: {i.get('reason', '')} (request #{(i.get('requests') or ['?'])[0]})" for i in items]
            findings.append(FindingData(f"{label[0].upper() + label[1:]} check inconclusive", "info", target,
                                        "No usable response, so this wasn't checked:\n" + "\n".join(lines),
                                        "webcheck-requests.txt"))

        to_rate = [f for f in findings if f.severity == "unrated"]
        if to_rate:
            summary = f"{len(to_rate)} issue{'' if len(to_rate) == 1 else 's'} to rate"
        else:
            summary = "No issues to rate"
        if data.get("target_status"):
            summary += f" · the target answered {data['target_status']}"
        summary += f" · {pages} page{'' if pages == 1 else 's'}, {requests} requests"
        if by_check:
            summary += " · inconclusive: " + ", ".join(CHECK_LABELS.get(c, c) for c in by_check)
        if skipped:
            summary += " · skipped: " + ", ".join(CHECK_LABELS.get(s.get("check"), s.get("check", "?")) for s in skipped)
        if not issues and not passed and not by_check:
            return ParseResult("empty", summary + ". No check reported a result: check the raw output.", findings)
        return ParseResult("partial" if by_check else "ok", summary, findings)


module = WebcheckModule()
