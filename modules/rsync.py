"""Rsync: list the modules (shared directories) an rsync daemon exposes without authentication.

Uses the rsync client itself (`rsync rsync://host:port/`), not Nmap's rsync-list-modules script.
Against a current rsyncd the NSE script returns "Failed to connect to rsync server" while the
client lists every module, so the client is the reliable choice. The listing is anonymous and
read-only — it names the modules, it doesn't read their contents.
"""
from __future__ import annotations

from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult, strip_ansi


class RsyncModule(Module):
    id = "rsync"
    name = "Rsync"
    description = "Lists the modules (shared directories) an rsync daemon exposes anonymously."
    binary = "rsync"
    apt_package = "rsync"
    target_type = "service"
    group = "infra"
    service_names = ("rsync",)
    service_label = "Rsync"
    family = "files"
    order = 58
    stdout_file = "rsync.out"
    # rsync exits 0 after listing; 10 is a socket/connection error (host down, refused).
    ok_exit_codes = (0, 10)
    expected_flags = ("--contimeout",)

    def options(self) -> list[Option]:
        return [
            Option("timeout", "Connection timeout", [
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
            raise ValueError("The Rsync module needs a host:port service target")
        host = f"[{t.host}]" if ":" in t.host else t.host
        # A trailing slash and no module name asks the daemon for its module list. (--no-motd is
        # not used: in current rsync it suppresses the whole listing, not just the MOTD banner.)
        return ["rsync", f"--contimeout={opts['timeout']}", f"rsync://{host}:{t.port}/"]

    def version_command(self) -> list[str]:
        return ["rsync", "--version"]

    def help_command(self) -> list[str]:
        return ["rsync", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        raw = strip_ansi(self.read_text(folder, self.stdout_file))
        # Strip only line endings, not trailing tabs — a module with no comment is "name<TAB>".
        lines = [ln.rstrip("\r\n") for ln in raw.splitlines()]
        text_lower = raw.lower()
        if "@error" in text_lower or "failed to connect" in text_lower or "connection refused" in text_lower:
            return ParseResult("empty", "Couldn't connect to the rsync daemon: nothing was listed. "
                               "Check the raw output.")

        modules_found: list[tuple[str, str]] = []
        for line in lines:
            # Each module row is "name<TAB>comment" (the comment may be empty). A daemon MOTD, if
            # one is configured, prints as plain lines with no tab, so keying on the tab skips it.
            if "\t" not in line:
                continue
            name, _, comment = line.partition("\t")
            name = name.strip()
            if name:
                modules_found.append((name, comment.strip()))

        if not modules_found:
            return ParseResult("empty", "The rsync daemon listed no modules. Check the raw output.")

        detail_lines = [f"  {name}" + (f" — {desc}" if desc else "") for name, desc in modules_found]
        n = len(modules_found)
        finding = FindingData(
            title=f"Rsync: {n} module{'s' if n != 1 else ''} listed (anonymous access)",
            severity="unrated", target=target,
            detail=f"The rsync daemon lists {n} module(s) without authentication:\n"
                   + "\n".join(detail_lines) +
                   "\n\nAnonymously listed modules may expose sensitive data. Check whether reading "
                   "their contents also needs no authentication.",
            raw_file=self.stdout_file,
        )
        return ParseResult("ok", f"{n} module{'s' if n != 1 else ''} listed", [finding])


module = RsyncModule()
