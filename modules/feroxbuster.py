"""Feroxbuster: content discovery."""
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from app.config import settings
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

SENSITIVE = re.compile(
    r"(/\.git|/\.svn|/\.hg|/\.env|/\.ds_store|\.htpasswd|\.htaccess|wp-config|phpinfo|"
    r"server-status|server-info|/backup|\.bak$|\.old$|\.orig$|\.swp$|~$|\.zip$|\.tar|\.gz$|\.7z$|"
    r"\.sql$|\.db$|/admin|/config|/debug|/console|/actuator|/swagger|/api-docs|/\.well-known/security\.txt)",
    re.IGNORECASE,
)
MAX_WORDLISTS = 300
NO_WORDLISTS = ("No wordlists found. Install SecLists (there's an Install button on the Tool check page), "
                "or add a folder of .txt wordlists to wordlist_dirs in config.toml.")


def find_wordlists() -> list[Choice]:
    choices = []
    for directory in settings.wordlist_dirs:
        path = Path(directory)
        if not path.is_dir():
            continue
        for file in sorted(path.glob("*.txt")):
            choices.append(Choice(str(file), f"{path.name}/{file.name}"))
            if len(choices) >= MAX_WORDLISTS:
                return choices
    return choices


class FeroxbusterModule(Module):
    id = "feroxbuster"
    name = "Feroxbuster"
    description = "Content discovery: finds files and directories from a wordlist."
    binary = "feroxbuster"
    target_type = "url"
    supports_proxy = True
    order = 40
    web_family = "crawl"
    apt_package = "feroxbuster"
    expected_flags = ("-u", "-w", "-d", "-s", "-k", "-p", "-o", "--rate-limit", "--json", "--no-state", "--quiet", "-H",
                      "--dont-scan")
    auth_header_flag = "-H"
    excludes_paths = True

    def help_command(self) -> list[str]:
        return ["feroxbuster", "-h"]


    def options(self) -> list[Option]:
        wordlists = find_wordlists()
        preferred = next((c.value for c in wordlists if c.value.endswith("raft-medium-directories.txt")),
                         wordlists[0].value if wordlists else "")
        return [
            Option("wordlist", "Wordlist", wordlists, default=preferred,
                   help="Text files found in the wordlist folders set in config.toml",
                   empty_message=NO_WORDLISTS),
            Option("depth", "Recursion depth", [
                Choice("1", "1 (no recursion)"),
                Choice("2", "2"),
                Choice("4", "4"),
            ], default="1"),
            Option("rate", "Request rate", [
                Choice("10", "10 req/s per directory"),
                Choice("50", "50 req/s per directory"),
                Choice("150", "150 req/s per directory"),
            ], default="10"),
            Option("status", "Status codes", [
                Choice("200,204,301,302,307,308,401,403,405", "Common (2xx, 3xx, 401, 403, 405)"),
                Choice("200,204,301,302,307,308", "Success and redirects"),
                Choice("200", "200 only"),
            ], default="200,204,301,302,307,308,401,403,405"),
            Option("tls", "TLS certificate", [
                Choice("ignore", "Ignore errors (-k)"),
                Choice("verify", "Verify"),
            ], default="ignore"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        cmd = [
            "feroxbuster", "-u", target,
            "-w", opts["wordlist"],
            "-d", opts["depth"],
            "--rate-limit", opts["rate"],
            "-s", *opts["status"].split(","),
            "--json", "-o", "ferox.json",
            "--no-state", "--quiet",
        ]
        if opts["tls"] == "ignore":
            cmd.append("-k")
        if ctx.proxy:
            cmd += ["-p", ctx.proxy]
        return cmd

    def exclude_args(self, target: str, paths: list[str]) -> list[str]:
        """--dont-scan: URLs on this site that are never requested or recursed into."""
        parts = urlsplit(target)
        args: list[str] = []
        for path in paths:
            args += ["--dont-scan", f"{parts.scheme}://{parts.netloc}/{path.strip('/')}"]
        return args

    def version_command(self) -> list[str]:
        return ["feroxbuster", "--version"]

    def input_files(self, opts: dict[str, str]) -> list[str]:
        return [opts["wordlist"]]

    def parse(self, folder: Path, target: str) -> ParseResult:
        text = self.read_text(folder, "ferox.json")
        responses = []
        saw_statistics = False
        bad_lines = 0
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                bad_lines += 1
                continue
            kind = obj.get("type") if isinstance(obj, dict) else None
            if kind == "response":
                responses.append(obj)
            elif kind == "statistics":
                saw_statistics = True
        if bad_lines and not responses and not saw_statistics:
            raise ParseError("ferox.json does not contain Feroxbuster JSON output")
        if not responses:
            note = "" if saw_statistics else " The scan may not have completed."
            return ParseResult("empty", f"No paths found.{note} Check the raw output.")

        findings: list[FindingData] = []
        listing = []
        sensitive = 0
        for r in sorted(responses, key=lambda r: r.get("url", "")):
            url = r.get("url", "")
            status = r.get("status", "?")
            length = r.get("content_length", "?")
            listing.append(f"{status}  {length:>8}  {url}")
            path = urlsplit(url).path or "/"
            if SENSITIVE.search(path):
                sensitive += 1
                findings.append(FindingData(
                    title=f"Potentially sensitive path: {path}", severity="unrated", target=target,
                    detail=f"HTTP {status} · {length} bytes · {url}", raw_file="ferox.json",
                ))
        findings.insert(0, FindingData(
            title=f"{len(responses)} path(s) discovered", severity="info", target=target,
            detail="\n".join(listing[:500]) + ("\n…" if len(listing) > 500 else ""), raw_file="ferox.json",
        ))
        summary = f"{len(responses)} path(s) found, {sensitive} potentially sensitive"
        if not saw_statistics:       # Feroxbuster writes its statistics last
            return ParseResult("partial", f"Partial: Feroxbuster didn't finish, results may be incomplete. {summary}",
                               findings)
        return ParseResult("ok", summary, findings)


module = FeroxbusterModule()
