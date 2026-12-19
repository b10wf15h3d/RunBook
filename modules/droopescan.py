"""droopescan: Drupal, SilverStripe and Moodle scanner. Offered only web targets where WhatWeb or httpx
detected one of them, and run with the scanner for the CMS that was detected."""
from __future__ import annotations

import json
from pathlib import Path

from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

# droopescan's scanner name for each CMS, as WhatWeb and httpx name it (lower case).
SCANNERS = {"drupal": "drupal", "silverstripe": "silverstripe", "moodle": "moodle"}
LABELS = {"drupal": "Drupal", "silverstripe": "SilverStripe", "moodle": "Moodle"}
CONNECT_ERRORS = ("ConnectionError", "Connection refused", "Max retries exceeded", "Name or service not known",
                  "Failed to establish a new connection", "timed out")


class DroopescanModule(Module):
    id = "droopescan"
    name = "droopescan"
    description = "Drupal, SilverStripe and Moodle scanner: version, modules, themes and interesting URLs."
    binary = "droopescan"
    target_type = "url"
    cms = tuple(SCANNERS)
    supports_proxy = True           # through HTTP_PROXY/HTTPS_PROXY, which droopescan's HTTP library reads
    order = 51
    pipx_package = "droopescan"
    # droopescan's last release imports modules Python 3.12 removed (imp, distutils). These bring them back.
    pipx_inject = ("zombie-imp", "setuptools")
    stdout_file = "droopescan.json"  # droopescan prints its JSON; it has no output-file option
    expected_flags = ("--url", "--enumerate", "--number", "--threads", "--output", "--hide-progressbar")
    no_targets_text = ("Run WhatWeb or httpx on your web targets first. droopescan is offered the in-scope web "
                       "targets where either of them detected Drupal, SilverStripe or Moodle.")

    def help_command(self) -> list[str]:
        return ["droopescan", "scan", "drupal", "--help"]

    def version_command(self) -> list[str]:
        return ["pipx", "list", "--short"]

    def options(self) -> list[Option]:
        return [
            Option("enumerate", "Enumerate", [
                Choice("a", "Everything: version, modules, themes, interesting URLs"),
                Choice("v", "Version only"),
                Choice("i", "Interesting URLs only"),
                Choice("p", "Modules (plugins) only"),
            ], default="a"),
            Option("number", "Module and theme names to try", [
                Choice("100", "100 most common"),
                Choice("1000", "1000 (droopescan default)"),
                Choice("all", "All"),
            ], default="1000", production_default="100"),
            Option("threads", "Threads", [
                Choice("1", "1"),
                Choice("4", "4 (droopescan default)"),
                Choice("10", "10"),
            ], default="4", production_default="1"),
        ]

    @staticmethod
    def scanner_for(ctx: Context) -> str:
        """The droopescan scanner for what was detected on the target (Drupal if several were)."""
        for name in SCANNERS:
            if name in ctx.detected_cms:
                return SCANNERS[name]
        return "drupal"

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        cmd = []
        if ctx.proxy:
            # droopescan has no proxy option. env sets the variables its HTTP library reads, without a shell.
            cmd = ["env", f"HTTP_PROXY={ctx.proxy}", f"HTTPS_PROXY={ctx.proxy}"]
        return cmd + ["droopescan", "scan", self.scanner_for(ctx), "--url", target, "--enumerate", opts["enumerate"],
                      "--number", opts["number"], "--threads", opts["threads"], "--output", "json",
                      "--hide-progressbar"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        text = self.read_text(folder, self.stdout_file)
        lines = [line.strip() for line in text.replace("\r", "\n").splitlines() if line.strip()]
        json_lines = [line for line in lines if line.startswith("{")]
        if not json_lines:
            if any(err in text for err in CONNECT_ERRORS):
                return ParseResult("empty", "droopescan couldn't connect to the target. Check the raw output.")
            raise ParseError("droopescan printed no JSON result")
        try:
            data = json.loads(json_lines[-1])
        except json.JSONDecodeError as exc:
            raise ParseError(f"droopescan's JSON output is not valid ({exc})") from exc
        if not isinstance(data, dict) or "host" not in data:
            raise ParseError("unexpected structure in droopescan's JSON output")

        cms = LABELS.get(str(data.get("cms_name", "")).lower(), str(data.get("cms_name") or "CMS"))
        url = str(data.get("host") or target)
        findings: list[FindingData] = []

        def section(key: str) -> list:
            value = data.get(key)
            if not isinstance(value, dict):
                return []
            finds = value.get("finds") or []
            return finds if isinstance(finds, list) else []

        versions = [str(v) for v in section("version")]
        if len(versions) == 1:
            findings.append(FindingData(title=f"{cms} {versions[0]}", severity="info", target=url,
                                        detail="Identified from the hashes of files that change between versions.",
                                        raw_file=self.stdout_file))
        elif versions:
            findings.append(FindingData(title=f"{cms} version: one of {', '.join(versions[:6])}"
                                              + (" ..." if len(versions) > 6 else ""),
                                        severity="info", target=url, detail="Possible versions: " + ", ".join(versions),
                                        raw_file=self.stdout_file))

        counts = {}
        for key, label in (("plugins", "module"), ("themes", "theme")):
            items = [i for i in section(key) if isinstance(i, dict)]
            counts[key] = len(items)
            if not items:
                continue
            lines = []
            for item in items:
                lines.append(f"{item.get('name', '?')}  {item.get('url', '')}".rstrip())
                for extra in item.get("imu") or []:
                    if isinstance(extra, dict):
                        lines.append(f"    {extra.get('description', '')}: {extra.get('url', '')}")
            findings.append(FindingData(title=f"{len(items)} {cms} {label}(s) found", severity="info", target=url,
                                        detail="\n".join(lines), raw_file=self.stdout_file))

        interesting = [i for i in section("interesting urls") if isinstance(i, dict)]
        for item in interesting:
            findings.append(FindingData(
                title=f"Interesting URL: {item.get('description') or 'URL'}: {item.get('url', '')}"[:240],
                severity="info", target=url, detail=f"URL: {item.get('url', '')}", raw_file=self.stdout_file))

        version_text = (f"{cms} {versions[0]}" if len(versions) == 1 else
                        f"{cms} version: {len(versions)} candidates" if versions else f"{cms} version not identified")
        summary = (f"{version_text}, {counts.get('plugins', 0)} module(s), {counts.get('themes', 0)} theme(s), "
                   f"{len(interesting)} interesting URL(s). droopescan doesn't check for known vulnerabilities: "
                   "compare the version with the CMS's security advisories.")
        return ParseResult("ok", summary, findings)


module = DroopescanModule()
