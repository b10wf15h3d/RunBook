"""httpx (ProjectDiscovery): checks which host:port pairs actually answer HTTP, with their status,
title, server and technologies.

It works on a host, IP or network. By default it probes the web services already discovered on
that target (for example by Nmap); otherwise it probes common web ports. Results are stored on the
discovered services, so the web modules' target dropdowns show what httpx found, and a live web
service Nmap didn't recognise becomes a web target.

Kali packages it as httpx-toolkit, because "httpx" is the name of a Python HTTP client's command.
-probe makes httpx also report targets that didn't respond ("failed": true), so a missing
response is recorded positively rather than guessed.
"""
from __future__ import annotations

import json
from pathlib import Path

from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult, ProbeData

COMMON_PORTS = "80,443,8000,8008,8080,8081,8443,8888,9000,9443"


class HttpxModule(Module):
    id = "httpx"
    name = "httpx"
    description = "Confirms which services answer HTTP, with status, title and technologies."
    binary = "httpx-toolkit"
    apt_package = "httpx-toolkit"
    target_type = "host"
    group = "discovery"
    supports_proxy = True
    order = 12
    expected_flags = ("-u", "-p", "-sc", "-title", "-server", "-cl", "-location", "-ip", "-probe", "-td",
                      "-fr", "-fhr", "-rl", "-proxy", "-duc", "-j", "-o")

    def options(self) -> list[Option]:
        return [
            Option("inputs", "Probe", [
                Choice("services", "Web services already discovered (e.g. by Nmap)"),
                Choice("ports", "Common web ports"),
            ], default="services",
               help="If no web services have been discovered on the target yet, common web ports are probed"),
            Option("tech", "Technology detection", [
                Choice("on", "On (-td)"),
                Choice("off", "Off"),
            ], default="on"),
            Option("redirects", "Redirects", [
                Choice("none", "Don't follow"),
                Choice("host", "Follow on the same host (-fhr)"),
                Choice("all", "Follow all (-fr)"),
            ], default="none"),
            Option("rate", "Request rate", [
                Choice("10", "10 req/s"),
                Choice("50", "50 req/s"),
                Choice("150", "150 req/s (httpx default)"),
            ], default="50", production_default="10"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        if opts["inputs"] == "services" and ctx.web_services:
            cmd = ["httpx-toolkit", "-u", ",".join(ctx.web_services)]
        else:
            cmd = ["httpx-toolkit", "-u", target, "-p", COMMON_PORTS]
        cmd += ["-sc", "-title", "-server", "-cl", "-location", "-ip", "-probe"]
        if opts["tech"] == "on":
            cmd.append("-td")
        if opts["redirects"] == "host":
            cmd.append("-fhr")
        elif opts["redirects"] == "all":
            cmd.append("-fr")
        cmd += ["-rl", opts["rate"]]
        if ctx.proxy:
            cmd += ["-proxy", ctx.proxy]
        cmd += ["-duc", "-j", "-o", "httpx.jsonl"]
        return cmd

    def version_command(self) -> list[str]:
        return ["httpx-toolkit", "-version"]

    def help_command(self) -> list[str]:
        return ["httpx-toolkit", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        path = folder / "httpx.jsonl"
        text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
        if not text.strip():
            return ParseResult("empty", "No results: httpx wrote no output. Check the raw output.")

        probes: list[ProbeData] = []
        raw: dict[int, dict] = {}    # httpx's full result for each live probe, for the finding detail
        bad_lines = 0
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                bad_lines += 1
                continue
            if not isinstance(item, dict) or not (item.get("url") or item.get("input")):
                bad_lines += 1
                continue
            url = item.get("url") or item.get("input")
            if item.get("failed"):
                probes.append(ProbeData(url=url, live=False, error=str(item.get("error", ""))))
                continue
            tech = item.get("tech") or []
            probes.append(ProbeData(
                url=url, live=True, status=item.get("status_code"), title=str(item.get("title") or ""),
                server=str(item.get("webserver") or ""), tech=", ".join(str(t) for t in tech)))
            raw[len(probes) - 1] = item
        if not probes:
            raise ParseError("httpx.jsonl does not contain httpx JSON results")

        findings: list[FindingData] = []
        live = [(i, p) for i, p in enumerate(probes) if p.live]
        dead = [p for p in probes if not p.live]
        for i, p in live:
            item = raw.get(i, {})
            detail = [f"Status: {p.status}"]
            for label, value in (("Title", p.title), ("Server", p.server), ("Technologies", p.tech),
                                 ("Redirects to", item.get("location")), ("Content length", item.get("content_length")),
                                 ("IP", item.get("host_ip") or ", ".join(item.get("a") or []))):
                if value not in (None, "", []):
                    detail.append(f"{label}: {value}")
            findings.append(FindingData(
                title=f"Web service: HTTP {p.status}" + (f" · {p.title}" if p.title else ""), severity="info",
                target=p.url, detail="\n".join(detail), raw_file="httpx.jsonl"))
        if dead:
            findings.append(FindingData(
                title=f"{len(dead)} target(s) didn't answer HTTP", severity="info", target=target,
                detail="\n".join(f"{p.url}  {p.error}".rstrip() for p in dead), raw_file="httpx.jsonl"))
        summary = f"{len(live)} live web service(s), {len(dead)} not answering HTTP"
        if bad_lines:
            summary += f" ({bad_lines} unreadable line(s): check raw output)"
        return ParseResult("ok", summary, findings, probes=probes)


module = HttpxModule()
