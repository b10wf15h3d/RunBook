"""ffuf: fast content discovery by fuzzing a path on the target with a wordlist."""
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.feroxbuster import NO_WORDLISTS, SENSITIVE, find_wordlists

MAX_LISTED = 500
EXTENSIONS = {
    "none": "",
    "web": ".php,.html,.txt",
    "backup": ".bak,.old,.zip,.tar.gz",
    "aspnet": ".aspx,.asp,.config",
}


class FfufModule(Module):
    id = "ffuf"
    name = "ffuf"
    description = "Fast content discovery: fuzzes paths on the target from a wordlist."
    binary = "ffuf"
    target_type = "url"
    supports_proxy = True
    order = 45
    web_family = "crawl"
    apt_package = "ffuf"
    expected_flags = ("-u", "-w", "-mc", "-e", "-ac", "-recursion", "-recursion-depth", "-rate", "-maxtime",
                      "-x", "-replay-proxy", "-c", "-noninteractive", "-of", "-o", "-H")
    auth_header_flag = "-H"

    def help_command(self) -> list[str]:
        return ["ffuf", "-h"]


    def options(self) -> list[Option]:
        wordlists = find_wordlists()
        preferred = next((c.value for c in wordlists if c.value.endswith("raft-medium-directories.txt")),
                         wordlists[0].value if wordlists else "")
        return [
            Option("wordlist", "Wordlist", wordlists, default=preferred,
                   help="Text files found in the wordlist folders set in config.toml",
                   empty_message=NO_WORDLISTS),
            Option("extensions", "Extensions", [
                Choice("none", "None"),
                Choice("web", ".php .html .txt"),
                Choice("backup", ".bak .old .zip .tar.gz"),
                Choice("aspnet", ".aspx .asp .config"),
            ], default="none"),
            Option("status", "Match status codes", [
                Choice("200,204,301,302,307,308,401,403,405", "Common (2xx, 3xx, 401, 403, 405)"),
                Choice("200,204,301,302,307,308", "Success and redirects"),
                Choice("200", "200 only"),
            ], default="200,204,301,302,307,308,401,403,405"),
            Option("calibrate", "Auto-calibration", [
                Choice("on", "On (-ac): filters wildcard responses"),
                Choice("off", "Off"),
            ], default="on"),
            Option("recursion", "Recursion", [
                Choice("off", "Off"),
                Choice("1", "Depth 1"),
                Choice("2", "Depth 2"),
            ], default="off"),
            Option("rate", "Request rate", [
                Choice("10", "10 req/s"),
                Choice("50", "50 req/s"),
                Choice("150", "150 req/s"),
            ], default="10"),
            Option("maxtime", "Time limit", [
                Choice("600", "10 minutes"),
                Choice("1800", "30 minutes"),
                Choice("3600", "1 hour"),
            ], default="1800"),
            Option("proxy_mode", "Burp proxy (when set)", [
                Choice("all", "All requests (-x)"),
                Choice("matches", "Matches only (-replay-proxy)"),
            ], default="all", help="Matches only keeps Burp's history to the paths ffuf found"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        cmd = ["ffuf", "-u", target.rstrip("/") + "/FUZZ", "-w", opts["wordlist"], "-mc", opts["status"]]
        if EXTENSIONS[opts["extensions"]]:
            cmd += ["-e", EXTENSIONS[opts["extensions"]]]
        if opts["calibrate"] == "on":
            cmd.append("-ac")
        if opts["recursion"] != "off":
            cmd += ["-recursion", "-recursion-depth", opts["recursion"]]
        cmd += ["-rate", opts["rate"], "-maxtime", opts["maxtime"]]
        if ctx.proxy:
            cmd += ["-x" if opts["proxy_mode"] == "all" else "-replay-proxy", ctx.proxy]
        cmd += ["-c", "-noninteractive", "-of", "json", "-o", "ffuf.json"]
        return cmd

    def version_command(self) -> list[str]:
        return ["ffuf", "-V"]

    def input_files(self, opts: dict[str, str]) -> list[str]:
        return [opts["wordlist"]]

    def request_errors(self, folder: Path) -> tuple[int, int]:
        """(requests sent, requests that got no answer), from ffuf's progress lines. ffuf counts an unanswered
        request as an error, carries on, and exits as if all was well. A recursive job starts the counts again,
        so each job's last line is added up."""
        sent = errors = 0
        last = (0, 0)
        for done, failed in re.findall(r"Progress: \[(\d+)/\d+\].*?Errors: (\d+)", self.console(folder)):
            now = (int(done), int(failed))
            if now[0] < last[0]:
                sent, errors = sent + last[0], errors + last[1]
            last = now
        return sent + last[0], errors + last[1]

    def partial_reason(self, folder: Path) -> str:
        if "Maximum running time" in self.console(folder):
            return "ffuf reached its time limit before finishing the wordlist"
        sent, errors = self.request_errors(folder)
        # When none did, parse() says nothing was tested, which is more than "partial"
        return f"{errors:,} of {sent:,} requests got no answer" if 0 < errors < sent else ""

    def parse(self, folder: Path, target: str) -> ParseResult:
        path = folder / "ffuf.json"
        if not path.exists():
            return ParseResult("empty", "ffuf wrote no results file: the scan may not have completed. "
                                        "Check the raw output.")
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(f"ffuf.json is not valid JSON ({exc})") from exc
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ParseError("ffuf.json is not ffuf's JSON output")

        results = [r for r in data["results"] if isinstance(r, dict) and r.get("url")]
        if not results:
            sent, errors = self.request_errors(folder)
            if errors and errors >= sent:
                return ParseResult("empty", f"Nothing was tested: none of the {sent:,} requests got an answer. "
                                            "The target may be down, or blocking this machine.")
            # ffuf writes the file when it finishes, so otherwise an empty list means nothing matched.
            return ParseResult("ok", "No paths matched")

        findings: list[FindingData] = []
        listing = []
        sensitive = 0
        for r in sorted(results, key=lambda r: r.get("url", "")):
            url = r["url"]
            status = r.get("status", "?")
            length = r.get("length", "?")
            redirect = r.get("redirectlocation") or ""
            listing.append(f"{status}  {length:>8}  {url}" + (f"  -> {redirect}" if redirect else ""))
            path_part = urlsplit(url).path or "/"
            if SENSITIVE.search(path_part):
                sensitive += 1
                findings.append(FindingData(
                    title=f"Potentially sensitive path: {path_part}", severity="unrated", target=target,
                    detail=f"HTTP {status} · {length} bytes · {url}", raw_file="ffuf.json",
                ))
        findings.insert(0, FindingData(
            title=f"{len(results)} path(s) discovered", severity="info", target=target,
            detail="\n".join(listing[:MAX_LISTED]) + ("\n…" if len(listing) > MAX_LISTED else ""),
            raw_file="ffuf.json",
        ))
        return ParseResult("ok", f"{len(results)} path(s) found, {sensitive} potentially sensitive", findings)


module = FfufModule()
