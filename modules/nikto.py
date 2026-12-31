"""Nikto: web server checks."""
from __future__ import annotations

import json
import re
from pathlib import Path

from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult


class NiktoModule(Module):
    id = "nikto"
    name = "Nikto"
    description = "Web server checks for dangerous files, misconfiguration and outdated software."
    binary = "nikto"
    target_type = "url"
    supports_proxy = True
    # Nikto can exit non-zero after a completed scan, so 1 is accepted. Output is parsed either way.
    ok_exit_codes = (0, 1)
    order = 30
    web_family = "vuln"
    apt_package = "nikto"
    expected_flags = ("-host", "-Tuning", "-Pause", "-maxtime", "-Format", "-output", "-ask", "-nointeractive", "-useproxy",
                      "-Add-header")
    auth_header_flag = "-Add-header"

    def help_command(self) -> list[str]:
        return ["nikto", "-Help"]


    def options(self) -> list[Option]:
        return [
            Option("tuning", "Tests", [
                Choice("x6", "All except denial of service"),
                Choice("123b", "Quick: files, misconfig, disclosure, software ID"),
            ], default="x6"),
            Option("pause", "Pause between requests", [
                Choice("0", "None"),
                Choice("1", "1 second"),
                Choice("2", "2 seconds"),
            ], default="1"),
            Option("maxtime", "Time limit", [
                Choice("30m", "30 minutes"),
                Choice("1h", "1 hour"),
                Choice("3h", "3 hours"),
            ], default="1h"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        cmd = [
            "nikto", "-host", target,
            "-Tuning", opts["tuning"],
            "-Pause", opts["pause"],
            "-maxtime", opts["maxtime"],
            "-Format", "json", "-output", "nikto.json",
            "-ask", "no", "-nointeractive",
        ]
        if ctx.proxy:
            cmd += ["-useproxy", ctx.proxy]
        return cmd

    def version_command(self) -> list[str]:
        return ["nikto", "-Version"]

    def partial_reason(self, folder: Path) -> str:
        console = self.console(folder).lower()
        if "maximum execution time" in console:
            return "Nikto reached its time limit before finishing its checks"
        if re.search(r"error limit \(\d+\) reached", console):
            return "Nikto gave up on the host after too many errors"
        return ""

    def parse(self, folder: Path, target: str) -> ParseResult:
        text = self.read_text(folder, "nikto.json").strip()
        if not text:
            return ParseResult("empty", "No results: Nikto wrote no output. Check the raw output.")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(f"nikto.json is not valid JSON ({exc})") from exc
        hosts = data if isinstance(data, list) else [data]
        if not hosts:
            return ParseResult("empty", "No results: Nikto reported no hosts. Check the raw output.")

        findings: list[FindingData] = []
        failures: list[str] = []
        for host in hosts:
            if not isinstance(host, dict) or "vulnerabilities" not in host:
                raise ParseError("unexpected structure in nikto.json")
            where = f"{host.get('host') or host.get('ip', '')}:{host.get('port', '')}".strip(":")
            for item in host.get("vulnerabilities") or []:
                msg = str(item.get("msg", "")).strip() or "(no message)"
                ident = item.get("id", "")
                if str(ident).upper() == "FAIL" or msg.startswith("Unable to connect to "):
                    failures.append(msg)       # Nikto lists "couldn't connect" among the vulnerabilities
                    continue
                refs = item.get("references") or item.get("OSVDB") or ""
                detail = f"Nikto ID {ident} · {item.get('method', '')} {item.get('url', '')}".strip()
                if refs:
                    detail += f"\nReferences: {refs}"
                findings.append(FindingData(
                    title=msg[:240], severity="unrated", target=where or target,
                    detail=detail, raw_file="nikto.json",
                ))
        summary = f"{len(findings)} item(s) reported for review"
        if failures and not findings:
            return ParseResult("empty", f"Nothing was tested. Nikto said: {failures[0][:240]}")
        if failures:
            return ParseResult("partial", f"Partial: Nikto lost its connection ({failures[0][:240]}). {summary}", findings)
        return ParseResult("ok", summary, findings)


module = NiktoModule()
