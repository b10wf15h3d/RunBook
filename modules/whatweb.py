"""WhatWeb: technology fingerprinting."""
from __future__ import annotations

import json
from pathlib import Path

from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult


def _load_entries(text: str) -> list[dict]:
    """WhatWeb writes a JSON array; older versions write one object per line. Accept both."""
    stripped = text.strip()
    if not stripped:
        return []
    try:
        data = json.loads(stripped)
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        pass
    entries = []
    for line in stripped.splitlines():
        line = line.strip().rstrip(",")
        if line in ("", "[", "]"):
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ParseError(f"whatweb.json is not valid JSON ({exc})") from exc
    return entries


def _describe(name: str, data) -> str:
    parts = [name]
    if isinstance(data, dict):
        for key in ("version", "string", "os", "module", "account"):
            values = data.get(key)
            if values:
                parts.append(f"{key}: {', '.join(str(v) for v in values)}")
    return " · ".join(parts)


class WhatWebModule(Module):
    id = "whatweb"
    name = "WhatWeb"
    description = "Technology fingerprinting: servers, frameworks, CMS and versions."
    binary = "whatweb"
    target_type = "url"
    supports_proxy = True
    order = 20
    web_family = "fingerprint"
    apt_package = "whatweb"
    expected_flags = ("-a", "--log-json", "--proxy", "--header")
    auth_header_flag = "--header"

    def help_command(self) -> list[str]:
        return ["whatweb", "--help"]

    def options(self) -> list[Option]:
        return [
            Option("aggression", "Aggression", [
                Choice("1", "1 Stealthy (one request)"),
                Choice("3", "3 Aggressive"),
            ], default="1", production_default="1"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        cmd = ["whatweb", "-a", opts["aggression"], "--log-json=whatweb.json"]
        if ctx.proxy:
            cmd += ["--proxy", self.proxy_hostport(ctx.proxy)]
        cmd.append(target)
        return cmd

    def version_command(self) -> list[str]:
        return ["whatweb", "--version"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        entries = _load_entries(self.read_text(folder, "whatweb.json"))
        if not entries:
            return ParseResult("empty", "No results: the target may be unreachable. Check the raw output.")
        findings: list[FindingData] = []
        tech_count = 0
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("plugins", {}), dict):
                raise ParseError("unexpected structure in whatweb.json")
            plugins = entry.get("plugins", {})
            url = entry.get("target", target)
            status = entry.get("http_status", "?")
            lines = [_describe(name, data) for name, data in sorted(plugins.items())]
            tech_count += len(lines)
            findings.append(FindingData(
                title=f"Technologies detected ({len(lines)}) · HTTP {status}",
                severity="info", target=url, detail="\n".join(lines), raw_file="whatweb.json",
            ))
            for name, data in sorted(plugins.items()):
                if isinstance(data, dict) and data.get("version"):
                    findings.append(FindingData(
                        title=f"Version disclosed: {name} {', '.join(str(v) for v in data['version'])}",
                        severity="info", target=url, detail=_describe(name, data), raw_file="whatweb.json",
                    ))
        return ParseResult("ok", f"{len(entries)} response(s), {tech_count} technologies identified", findings)


module = WhatWebModule()
