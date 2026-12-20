"""shcheck: HTTP security header checks (https://github.com/santoru/shcheck).

shcheck has no output-file option: with -j it prints JSON to the terminal and errors alongside.
So this module sets stdout_file, and the job runner saves the tool's raw terminal output,
untouched, as shcheck.out. The parser reads the JSON from that file.

shcheck isn't packaged for Kali. It's installed with pipx (pipx install shcheck), which puts
shcheck.py in ~/.local/bin; RunBook adds that folder to its PATH.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

UNSAFE_CSP = ("'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'", "'wasm-unsafe-eval'")
ERROR_HINTS = ("unreachable", "Certificate validation error", "HTTP error", "Unknown url type",
               "Unknown protocol", "Couldn't read a response")


class ShcheckModule(Module):
    id = "shcheck"
    name = "shcheck"
    description = "HTTP security headers: missing, insecure and information-disclosing headers."
    binary = "shcheck.py"
    pipx_package = "shcheck"
    target_type = "url"
    supports_proxy = True
    stdout_file = "shcheck.out"
    order = 22
    web_family = "headers"
    expected_flags = ("-j", "-m", "-i", "-x", "-k", "-d", "--proxy", "--colours", "--no-follow", "-a")
    auth_header_flag = "-a"

    def options(self) -> list[Option]:
        return [
            Option("method", "Request method", [
                Choice("GET", "GET"),
                Choice("HEAD", "HEAD (shcheck default)"),
            ], default="GET"),
            Option("redirects", "Redirects", [
                Choice("follow", "Follow"),
                Choice("nofollow", "Don't follow (--no-follow)"),
            ], default="follow"),
            Option("deprecated", "Deprecated headers", [
                Choice("hide", "Don't report"),
                Choice("show", "Report missing deprecated headers (-k)"),
            ], default="hide"),
            Option("tls", "TLS certificate", [
                Choice("ignore", "Ignore errors (-d)"),
                Choice("verify", "Verify"),
            ], default="ignore"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        cmd = ["shcheck.py", "-j", "-m", opts["method"], "-i", "-x", "--colours=none"]
        if opts["redirects"] == "nofollow":
            cmd.append("--no-follow")
        if opts["deprecated"] == "show":
            cmd.append("-k")
        if opts["tls"] == "ignore":
            cmd.append("-d")
        if ctx.proxy:
            cmd += ["--proxy", ctx.proxy]
        cmd.append(target)
        return cmd

    def version_command(self) -> list[str]:
        return ["pipx", "list", "--short"]

    def help_command(self) -> list[str]:
        return ["shcheck.py", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        text = self.read_text(folder, self.stdout_file)
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        json_lines = [line for line in lines if line.startswith("{")]
        errors = [line for line in lines if not line.startswith("{")]
        if not json_lines:
            if any(hint in line for line in errors for hint in ERROR_HINTS):
                return ParseResult("empty", f"No result: {errors[0]}")
            raise ParseError("shcheck.out has no JSON output")
        try:
            data = json.loads(json_lines[-1])
        except json.JSONDecodeError as exc:
            raise ParseError(f"shcheck's JSON output is not valid ({exc})") from exc
        if not isinstance(data, dict):
            raise ParseError("unexpected structure in shcheck's JSON output")
        if not data:
            reason = errors[0] if errors else "shcheck got no response"
            return ParseResult("empty", f"No result: {reason}")

        findings: list[FindingData] = []
        totals = {"missing": 0, "insecure": 0, "present": 0, "disclosure": 0}
        for url, result in data.items():
            if not isinstance(result, dict) or "present" not in result or "missing" not in result:
                raise ParseError("unexpected structure in shcheck's JSON output")
            present = result.get("present") or {}
            missing = result.get("missing") or []
            disclosure = result.get("information_disclosure") or {}
            caching = result.get("caching") or {}

            for header in missing:
                totals["missing"] += 1
                findings.append(FindingData(
                    title=f"Missing security header: {header}", severity="unrated", target=url,
                    detail=f"{header} is not set on {url}", raw_file=self.stdout_file))

            for header, value in present.items():
                issue = self._insecure_value(header, str(value))
                if issue:
                    totals["insecure"] += 1
                    findings.append(FindingData(
                        title=f"Insecure {header}: {issue}", severity="unrated", target=url,
                        detail=f"{header}: {value}", raw_file=self.stdout_file))
            totals["present"] += len(present)
            if present:
                findings.append(FindingData(
                    title=f"{len(present)} security header(s) present", severity="info", target=url,
                    detail="\n".join(f"{h}: {v}" for h, v in present.items()), raw_file=self.stdout_file))

            for header, value in disclosure.items():
                totals["disclosure"] += 1
                findings.append(FindingData(
                    title=f"Information disclosure header: {header}: {value}"[:240], severity="info",
                    target=url, detail=f"{header}: {value}", raw_file=self.stdout_file))
            if caching:
                findings.append(FindingData(
                    title=f"Caching headers ({len(caching)})", severity="info", target=url,
                    detail="\n".join(f"{h}: {v}" for h, v in caching.items()), raw_file=self.stdout_file))

        summary = (f"{totals['missing']} missing, {totals['insecure']} insecure, {totals['present']} present; "
                   f"{totals['disclosure']} information disclosure header(s)")
        return ParseResult("ok", summary, findings)

    @staticmethod
    def _insecure_value(header: str, value: str) -> str:
        """The value checks shcheck makes in its text output, which its JSON doesn't include."""
        name = header.lower()
        if name == "strict-transport-security" and re.search(r"max-age\s*=\s*0\b", value):
            return "max-age=0 disables HSTS"
        if name == "referrer-policy" and value.strip().lower() == "unsafe-url":
            return "unsafe-url sends the full URL to other sites"
        if name == "x-xss-protection" and value.strip() == "0":
            return "set to 0"
        if name == "content-security-policy":
            found = [u for u in UNSAFE_CSP if u in value]
            if found:
                return "allows " + ", ".join(found)
        return ""


module = ShcheckModule()
