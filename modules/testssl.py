"""testssl.sh: TLS protocols, ciphers, certificate and known TLS vulnerabilities."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

# testssl.sh's own severity ratings, mapped onto RunBook's scale. OK, INFO and DEBUG aren't findings.
SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "WARN": "unrated"}
# Exit codes of 241 and above are testssl.sh's own errors (bad arguments, can't connect, and so on).
# Lower values are returned after a completed scan.
COMPLETED = tuple(range(0, 241))
# On External infrastructure engagements testssl.sh is also offered non-web TLS services Nmap identified.
# Services that start in plain text and upgrade with STARTTLS: Nmap's service name -> testssl.sh's --starttls name.
STARTTLS = {"smtp": "smtp", "submission": "smtp", "lmtp": "lmtp", "pop3": "pop3", "imap": "imap", "ftp": "ftp",
            "ldap": "ldap", "nntp": "nntp", "xmpp-client": "xmpp", "xmpp-server": "xmpp-server",
            "postgresql": "postgres", "mysql": "mysql", "sieve": "sieve"}
# Services that use TLS from the start, by Nmap's name. Nmap also marks others it saw TLS on (tunnel="ssl").
IMPLICIT_TLS = {"smtps", "imaps", "pop3s", "ldapssl", "ftps", "ftps-data", "snews", "ircs-u", "xmpps"}


class TestsslModule(Module):
    id = "testssl"
    name = "testssl.sh"
    description = "TLS protocols, ciphers, certificate and known TLS vulnerabilities."
    binary = "testssl"            # Kali installs it as "testssl"; "testssl.sh" is also accepted
    target_type = "url"
    supports_proxy = True
    ok_exit_codes = COMPLETED
    order = 25
    web_family = "headers"
    apt_package = "testssl.sh"
    expected_flags = ("--jsonfile", "--warnings", "--ip", "--proxy", "-p", "-U", "-S", "--starttls")
    service_names = tuple(sorted(set(STARTTLS) | IMPLICIT_TLS))
    service_label = "TLS"
    family = "tls"

    def help_command(self) -> list[str]:
        return [self.command_name(), "--help"]


    def resolved_path(self) -> str | None:
        return shutil.which("testssl") or shutil.which("testssl.sh")

    def command_name(self) -> str:
        if shutil.which("testssl"):
            return "testssl"
        if shutil.which("testssl.sh"):
            return "testssl.sh"
        return "testssl"

    def accepts_target(self, target: str) -> bool:
        # https:// web targets, or a host:port service (only ever offered on infrastructure engagements)
        return target.startswith("https://") or "://" not in target

    def accepts_service(self, name: str, tls: bool) -> bool:
        name = name.lower()
        if tls or name in IMPLICIT_TLS:
            return True
        return name in STARTTLS

    @staticmethod
    def starttls_for(ctx: Context) -> str:
        """--starttls protocol for a plain-text service that upgrades to TLS, or "" for TLS from the start."""
        if ctx.service_tls or ctx.service_name.lower() in IMPLICIT_TLS:
            return ""
        return STARTTLS.get(ctx.service_name.lower(), "")

    def options(self) -> list[Option]:
        return [
            Option("profile", "Checks", [
                Choice("full", "Full (default checks)"),
                Choice("protocols", "Protocols only (-p)"),
                Choice("vulns", "Vulnerabilities only (-U)"),
                Choice("cert", "Certificate and HTTP headers (-S -h)"),
            ], default="full"),
            Option("ips", "IP addresses", [
                Choice("all", "All the host resolves to"),
                Choice("one", "First only (--ip one)"),
            ], default="one"),
        ]

    @staticmethod
    def host_port(target: str) -> str:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        host = f"[{t.host}]" if ":" in t.host else t.host
        return f"{host}:{t.effective_port}"

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        cmd = [self.command_name(), "--jsonfile", "testssl.json", "--warnings", "batch"]
        cmd += {"full": [], "protocols": ["-p"], "vulns": ["-U"], "cert": ["-S", "-h"]}[opts["profile"]]
        if opts["ips"] == "one":
            cmd += ["--ip", "one"]
        starttls = self.starttls_for(ctx) if "://" not in target else ""
        if starttls:
            cmd += ["--starttls", starttls]
        if ctx.proxy and "://" in target:   # Burp only makes sense for web traffic
            cmd += ["--proxy", self.proxy_hostport(ctx.proxy)]
        cmd.append(self.host_port(target))
        return cmd

    def version_command(self) -> list[str]:
        return [self.command_name(), "--version"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        text = self.read_text(folder, "testssl.json").strip()
        if not text:
            return ParseResult("empty", "No results: testssl.sh wrote no output. Check the raw output.")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(f"testssl.json is not valid JSON ({exc}). The scan may not have finished.") from exc
        if not isinstance(data, list):
            raise ParseError("testssl.json is not testssl.sh's flat JSON output")

        findings: list[FindingData] = []
        counts: dict[str, int] = {}
        ok_checks = 0
        fatal = []
        finished = False
        for item in data:
            if not isinstance(item, dict) or "id" not in item or "severity" not in item:
                raise ParseError("unexpected structure in testssl.json")
            ident = str(item["id"])
            level = str(item["severity"]).upper()
            message = str(item.get("finding", "")).strip()
            if ident == "scanTime":
                finished = "interrupted" not in message.lower()
                continue
            if level == "FATAL":
                fatal.append(message or ident)
                continue
            if level == "OK":
                ok_checks += 1
            if level == "WARN" and str(item.get("ip", "")).strip("/ ") == "":
                continue  # a warning about the scanning machine (e.g. its OpenSSL), not the target
            severity = SEVERITY.get(level)
            if not severity:
                continue
            counts[severity] = counts.get(severity, 0) + 1
            detail = [f"testssl.sh ID {ident} · rated {level}"]
            if item.get("cve"):
                detail.append(f"CVE: {item['cve']}")
            if item.get("cwe"):
                detail.append(f"CWE: {item['cwe']}")
            if item.get("ip"):
                detail.append(f"Address: {item['ip']} port {item.get('port', '')}".strip())
            findings.append(FindingData(
                title=f"{ident}: {message}"[:240] if message else ident, severity=severity,
                target=target, detail="\n".join(detail), raw_file="testssl.json",
            ))

        if fatal and not findings and not ok_checks:
            return ParseResult("empty", f"testssl.sh couldn't scan the target: {fatal[0]}. Check the raw output.")
        order = ["critical", "high", "medium", "low", "unrated"]
        parts = [f"{counts[s]} {s}" for s in order if counts.get(s)]
        summary = (", ".join(parts) or "No issues rated LOW or above") + f"; {ok_checks} check(s) OK"
        if fatal:
            summary += f"; scan problem: {fatal[0]}"
        if fatal or not finished:
            why = "testssl.sh couldn't scan every address" if fatal else "testssl.sh didn't finish"
            return ParseResult("partial", f"Partial: {why}, results may be incomplete. {summary}", findings)
        return ParseResult("ok", summary, findings)


module = TestsslModule()
