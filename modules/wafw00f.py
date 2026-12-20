"""wafw00f: detects whether a web application firewall (WAF) sits in front of the target, and which.

Note: to provoke a WAF, wafw00f sends a handful of requests containing attack-like test strings
(an XSS snippet, a SQL UNION SELECT, a path traversal). They're harmless, but a client's
monitoring may notice them.

When a WAF is found, the other web modules show a warning for that target.
"""
from __future__ import annotations

import json
from pathlib import Path

from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

DOWN_HINTS = ("appears to be down", "Something went wrong")


class Wafw00fModule(Module):
    id = "wafw00f"
    name = "wafw00f"
    description = "Detects a WAF in front of the app, and which one. Sends a few attack-like test requests."
    binary = "wafw00f"
    apt_package = "wafw00f"
    target_type = "url"
    supports_proxy = True
    order = 18
    web_family = "fingerprint"
    expected_flags = ("-a", "-r", "-o", "-f", "-p", "-V")

    def options(self) -> list[Option]:
        return [
            Option("findall", "Detection", [
                Choice("first", "Stop at the first WAF found"),
                Choice("all", "Check every signature (-a)"),
            ], default="first"),
            Option("redirects", "Redirects", [
                Choice("follow", "Follow"),
                Choice("nofollow", "Don't follow (-r)"),
            ], default="follow"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        cmd = ["wafw00f", "-o", "wafw00f.json", "-f", "json"]
        if opts["findall"] == "all":
            cmd.append("-a")
        if opts["redirects"] == "nofollow":
            cmd.append("-r")
        if ctx.proxy:
            cmd += ["-p", ctx.proxy]
        cmd.append(target)
        return cmd

    def version_command(self) -> list[str]:
        return ["wafw00f", "-V"]

    def help_command(self) -> list[str]:
        return ["wafw00f", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        text = self.read_text(folder, "wafw00f.json").strip()
        try:
            data = json.loads(text) if text else []
        except json.JSONDecodeError as exc:
            raise ParseError(f"wafw00f.json is not valid JSON ({exc})") from exc
        if not isinstance(data, list):
            raise ParseError("wafw00f.json is not wafw00f's JSON output")
        if not data:
            log = folder / "stdout.log"
            console = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
            if any(hint in console for hint in DOWN_HINTS):
                return ParseResult("empty", "No result: wafw00f says the site appears to be down. Check the raw output.")
            return ParseResult("empty", "No result: wafw00f wrote no results. Check the raw output.")

        findings: list[FindingData] = []
        detected: list[str] = []
        for item in data:
            if not isinstance(item, dict) or "detected" not in item:
                raise ParseError("unexpected structure in wafw00f.json")
            url = item.get("url") or target
            if item["detected"]:
                firewall = str(item.get("firewall") or "Unknown")
                maker = str(item.get("manufacturer") or "")
                name = firewall if maker in ("", "None", "Unknown") else f"{firewall} ({maker})"
                detected.append(name)
                detail = [f"wafw00f identified {name} in front of {url}."]
                if item.get("trigger_url"):
                    detail.append(f"Request that triggered it: {item['trigger_url']}")
                detail.append("Other tools may be blocked or rate limited, which can hide or distort their "
                              "results. Consider lower request rates.")
                findings.append(FindingData(title=f"WAF detected: {name}", severity="info", target=url,
                                            detail="\n".join(detail), raw_file="wafw00f.json"))
        if detected:
            return ParseResult("ok", "WAF detected: " + ", ".join(detected), findings)
        findings.append(FindingData(
            title="No WAF detected", severity="info", target=target, raw_file="wafw00f.json",
            detail="wafw00f didn't recognise a WAF. That isn't proof there's none: some WAFs only react to "
                   "certain traffic, or aren't in wafw00f's signatures."))
        return ParseResult("ok", "No WAF detected (wafw00f can miss some WAFs)", findings)


module = Wafw00fModule()
