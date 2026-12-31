"""httpx (ProjectDiscovery): checks which host:port pairs actually answer HTTP, with their status,
title, server and technologies.

It works on a host, IP or network. By default it probes the web services already discovered on
that target (for example by Nmap); otherwise it probes common web ports. Results are stored on the
discovered services, so the web modules' target dropdowns show what httpx found, and a live web
service Nmap didn't recognise becomes a web target.

Screenshots (-ss) use a headless browser. RunBook always adds -system-chrome so httpx uses the
installed Chromium: without it httpx downloads a Chrome build from the internet when the scan
starts. -ss also makes httpx store every response; -srd output keeps that, and the screenshots
(output/screenshot/<host>/<hash>.png), inside the job's evidence folder. -esb and -ehb keep the
screenshot bytes and the rendered page out of httpx.jsonl. The browser uses the same proxy.

Kali packages it as httpx-toolkit, because "httpx" is the name of a Python HTTP client's command.
-probe makes httpx also report targets that didn't respond ("failed": true), so a missing
response is recorded positively rather than guessed.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult, ProbeData

COMMON_PORTS = "80,443,8000,8008,8080,8081,8443,8888,9000,9443"
STORE_DIR = "output"
# Names go-rod (httpx's browser library) looks for on PATH, among others.
CHROME_NAMES = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome")


def chrome_path() -> str | None:
    return next((p for p in (shutil.which(n) for n in CHROME_NAMES) if p), None)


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
                      "-fr", "-fhr", "-rl", "-proxy", "-duc", "-j", "-o", "-ss", "-system-chrome", "-esb", "-ehb", "-srd")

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
            Option("screenshot", "Screenshots", [
                Choice("off", "Off"),
                Choice("on", "On (-ss, headless Chromium)"),
            ], default="off",
               help="Saves a screenshot of each live page. The browser loads the whole page, scripts and "
                    "images included, so it sends more requests."),
            Option("rate", "Request rate", [
                Choice("10", "10 req/s"),
                Choice("50", "50 req/s"),
                Choice("150", "150 req/s (httpx default)"),
            ], default="10"),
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
        if opts["screenshot"] == "on":
            cmd += ["-ss", "-system-chrome", "-esb", "-ehb", "-srd", STORE_DIR]
        cmd += ["-duc", "-j", "-o", "httpx.jsonl"]
        return cmd

    def blocked(self, opts: dict[str, str]) -> list[str]:
        if opts.get("screenshot") == "on" and not chrome_path():
            return ["Screenshots need Chromium, which isn't installed. Install it from Tool check "
                    "(or: sudo apt install chromium), or turn screenshots off."]
        return []

    def version_command(self) -> list[str]:
        return ["httpx-toolkit", "-version"]

    @staticmethod
    def screenshot_file(folder: Path, item: dict) -> str:
        """The screenshot's path inside the job folder, if httpx saved one there."""
        candidates = []
        if item.get("screenshot_path_rel"):
            candidates.append(Path(STORE_DIR) / "screenshot" / str(item["screenshot_path_rel"]))
        if item.get("screenshot_path"):
            try:
                candidates.append(Path(str(item["screenshot_path"])).resolve().relative_to(folder.resolve()))
            except ValueError:
                pass
        for rel in candidates:
            path = (folder / rel).resolve()
            if folder.resolve() in path.parents and path.is_file():
                return rel.as_posix()
        return ""

    def help_command(self) -> list[str]:
        return ["httpx-toolkit", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        path = folder / "httpx.jsonl"
        text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
        if not text.strip():
            return ParseResult("empty", "No results: httpx wrote no output. Check the raw output.")

        command = (folder / "command.txt").read_text() if (folder / "command.txt").exists() else ""
        screenshots_requested = " -ss " in f" {command} "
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
                server=str(item.get("webserver") or ""), tech=", ".join(str(t) for t in tech),
                screenshot=self.screenshot_file(folder, item)))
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
            if p.screenshot:
                detail.append(f"Screenshot: {p.screenshot}")
            elif screenshots_requested:
                detail.append("Screenshot: not taken (httpx's warning is in stdout.log)")
            findings.append(FindingData(
                title=f"Web service: HTTP {p.status}" + (f" · {p.title}" if p.title else ""), severity="info",
                target=p.url, detail="\n".join(detail), raw_file="httpx.jsonl"))
        if dead:
            findings.append(FindingData(
                title=f"{len(dead)} target(s) didn't answer HTTP", severity="info", target=target,
                detail="\n".join(f"{p.url}  {p.error}".rstrip() for p in dead), raw_file="httpx.jsonl"))
        summary = f"{len(live)} live web service(s), {len(dead)} not answering HTTP"
        if screenshots_requested:
            taken = sum(1 for _, p in live if p.screenshot)
            summary += f", {taken} screenshot(s)" + (f" ({len(live) - taken} not taken)" if taken < len(live) else "")
        if bad_lines:
            summary += f" ({bad_lines} unreadable line(s): check raw output)"
        return ParseResult("partial" if bad_lines else "ok", summary, findings, probes=probes)


module = HttpxModule()
