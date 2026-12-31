"""WPScan: WordPress scanner. Offered only web targets where WhatWeb or httpx detected WordPress."""
from __future__ import annotations

import json
import os
from pathlib import Path

from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

# Interesting findings that are usually worth reporting. The rest (headers, readme, XML-RPC, WP-Cron, ...)
# are listed as info.
# The most WPScan returns without an API token, and the same with every known plugin and theme.
MOST = "p,t,tt,cb,dbe,bf,u1-50,m1-100"
ALL = "ap,at,tt,cb,dbe,bf,u1-50,m1-100"

NOTABLE_TYPES = {
    "debug_log", "full_path_disclosure", "backup_db", "upload_directory_listing", "upload_sql_dump",
    "emergency_pwd_reset_script", "duplicator_installer_log", "tmm_db_migrate", "registration",
    "php_disabled", "config_backup", "db_export", "backup_folder",
}


def wpscan_db_dirs() -> list[Path]:
    """Where WPScan keeps its database: ~/.wpscan/db (older versions, and newer ones if it exists),
    or $XDG_CACHE_HOME/wpscan/db (newer versions)."""
    xdg = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return [Path.home() / ".wpscan" / "db", xdg / "wpscan" / "db"]


def wpscan_db_present() -> bool:
    return any((d / "metadata.json").is_file() for d in wpscan_db_dirs())


def cvss_severity(cvss) -> str:
    """WPScan's vulnerability data has a CVSS v3 score for most entries; without one it's unrated."""
    try:
        score = float((cvss or {}).get("score"))
    except (TypeError, ValueError):
        return "unrated"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def _version(item) -> str:
    version = (item or {}).get("version") if isinstance(item, dict) else None
    return str(version.get("number") or "") if isinstance(version, dict) else ""


class WpscanModule(Module):
    id = "wpscan"
    name = "WPScan"
    description = "WordPress scanner: core version, plugins, themes, users and known vulnerabilities."
    binary = "wpscan"
    target_type = "url"
    cms = ("wordpress",)
    supports_proxy = True
    ok_exit_codes = (0, 5)          # 5: finished, and found at least one vulnerability
    order = 50
    apt_package = "wpscan"
    expected_flags = ("--url", "--format", "--output", "--enumerate", "--detection-mode", "--plugins-detection",
                      "--themes-detection",
                      "--throttle", "--disable-tls-checks", "--proxy", "--headers", "--cookie-string")
    auth_header_flag = "--headers"
    version_pattern = r"\d+\.\d+"
    no_targets_text = ("Run WhatWeb or httpx on your web targets first. WPScan is offered the in-scope web targets "
                       "where either of them detected WordPress.")

    def help_command(self) -> list[str]:
        return ["wpscan", "--hh"]

    def version_command(self) -> list[str]:
        return ["wpscan", "--version", "--no-banner"]

    def options(self) -> list[Option]:
        return [
            # Defaults return as much as possible WITHOUT an API token: the plugin and theme lists come from
            # WPScan's free database; only the vulnerability details for what's found need a token.
            Option("enumerate", "Enumerate", [
                Choice(MOST, "Everything: popular plugins and themes, timthumbs, config and DB backups, backup "
                             "folders, users 1-50, media 1-100 (most without an API token)"),
                Choice(ALL, "Everything, with every known plugin and theme (very slow: tens of thousands of requests)"),
                Choice("vp,vt,tt,cb,dbe,bf,u,m", "WPScan's -e default: vulnerable plugins and themes and the rest "
                                                 "(needs an API token: without one, vp and vt show nothing)"),
                Choice("p,t,u", "Popular plugins and themes, users 1-10 (lighter)"),
                Choice("vp,vt,u", "Vulnerable plugins and themes, users (needs an API token to show anything)"),
                Choice("off", "Off: core checks only (version, active theme, interesting findings)"),
            ], default="p,t,u",
                help="Plugins and themes are only found when they're enumerated. Without an API token WPScan still "
                     "lists them with versions; only their known vulnerabilities need the token."),
            Option("detection", "Detection mode", [
                Choice("mixed", "Mixed: passive and aggressive checks (most information, WPScan default)"),
                Choice("passive", "Passive: only what the pages show"),
                Choice("aggressive", "Aggressive only"),
            ], default="passive"),
            Option("plugins", "Plugin and theme detection", [
                Choice("mixed", "Mixed: what the pages show, plus a request for each listed plugin (most information)"),
                Choice("passive", "Passive: only what the pages show (WPScan default)"),
                Choice("aggressive", "Aggressive only"),
            ], default="passive"),
            Option("throttle", "Pause between requests", [
                Choice("0", "None"),
                Choice("500", "500 ms (one request at a time)"),
                Choice("1000", "1 second (one request at a time)"),
            ], default="500"),
            Option("update", "WPScan database", [
                Choice("yes", "Update first (--update): free, no token; keeps the plugin and theme lists current"),
                Choice("no", "Don't update (--no-update)"),
            ], default="yes",
                help="The database (plugin and theme lists, versions) is free and needs no token. Vulnerability "
                     "details need an API token, read from WPSCAN_API_TOKEN or ~/.wpscan/scan.yml, never the "
                     "command line."),
            Option("tls", "TLS certificate checks", [
                Choice("ignore", "Ignore (--disable-tls-checks)"),
                Choice("verify", "Verify"),
            ], default="ignore"),
        ]

    def blocked(self, opts: dict[str, str]) -> list[str]:
        if opts.get("update") == "no" and not wpscan_db_present():
            return ["WPScan's database hasn't been downloaded yet. Choose \"Update first\" for this scan, or run: "
                    "wpscan --update"]
        return []

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        cmd = ["wpscan", "--url", target, "--format", "json", "--output", "wpscan.json", "--no-banner",
               "--update" if opts["update"] == "yes" else "--no-update",
               "--detection-mode", opts["detection"]]
        if opts["enumerate"] != "off":
            cmd += ["--enumerate", opts["enumerate"], "--plugins-detection", opts["plugins"]]
            if any(part in ("t", "at", "vt") for part in opts["enumerate"].split(",")):
                cmd += ["--themes-detection", opts["plugins"]]
        if opts["throttle"] != "0":
            cmd += ["--throttle", opts["throttle"]]
        if opts["tls"] == "ignore":
            cmd.append("--disable-tls-checks")
        if ctx.proxy:
            cmd += ["--proxy", ctx.proxy]
        return cmd

    def auth_args(self, headers: list[tuple[str, str]]) -> list[str]:
        """--headers takes every header in one argument, separated by "; ", which is also what separates cookies:
        a login with two cookies would be read as a cookie and a broken header. So cookies go in --cookie-string."""
        cookies = [value for name, value in headers if name.lower() == "cookie"]
        others = [f"{name}: {value}" for name, value in headers if name.lower() != "cookie"]
        args = ["--cookie-string", "; ".join(cookies)] if cookies else []
        return args + (["--headers", "; ".join(others)] if others else [])

    def parse(self, folder: Path, target: str) -> ParseResult:
        text = self.read_text(folder, "wpscan.json").strip()
        if not text:
            raise ParseError("wpscan.json is empty")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(f"wpscan.json is not valid JSON ({exc})") from exc
        if not isinstance(data, dict):
            raise ParseError("unexpected structure in wpscan.json")
        if data.get("scan_aborted"):
            return ParseResult("empty", f"WPScan stopped: {str(data['scan_aborted']).strip()}")
        if "target_url" not in data and "effective_url" not in data:
            raise ParseError("wpscan.json has no scan results")

        url = str(data.get("effective_url") or data.get("target_url") or target)
        findings: list[FindingData] = []
        vulns = 0

        def add_vulns(component: str, item) -> None:
            nonlocal vulns
            listed = item.get("vulnerabilities") if isinstance(item, dict) else None
            for v in listed if isinstance(listed, list) else []:
                if not isinstance(v, dict):
                    continue
                vulns += 1
                refs = v.get("references") or {}
                detail = [f"Component: {component}"]
                if v.get("fixed_in"):
                    detail.append(f"Fixed in: {v['fixed_in']}")
                cves = [f"CVE-{c}" if not str(c).upper().startswith("CVE-") else str(c) for c in refs.get("cve", [])]
                if cves:
                    detail.append("CVE: " + ", ".join(cves))
                cvss = v.get("cvss") or {}
                if cvss.get("score"):
                    detail.append(f"CVSS: {cvss.get('score')}" + (f" {cvss['vector']}" if cvss.get("vector") else ""))
                if v.get("uuid"):
                    detail.append(f"WPScan: https://wpscan.com/vulnerability/{v['uuid']}")
                for link in refs.get("url", [])[:8]:
                    detail.append(f"Reference: {link}")
                findings.append(FindingData(
                    title=f"{v.get('title') or 'Vulnerability'}"[:240], severity=cvss_severity(cvss), target=url,
                    detail="\n".join(detail), raw_file="wpscan.json"))

        # WordPress itself
        version = data.get("version")
        core = ""
        if isinstance(version, dict) and version.get("number"):
            core = f"WordPress {version['number']}"
            status = str(version.get("status") or "")
            detail = [f"Status: {status or 'unknown'}", f"Released: {version.get('release_date') or 'unknown'}",
                      f"Found by: {version.get('found_by', '')}", f"Confidence: {version.get('confidence', '')}%"]
            detail += [f"  {e}" for e in version.get("interesting_entries") or []]
            findings.append(FindingData(
                title=f"{core} ({status})" if status else core,
                severity="unrated" if status == "insecure" else "info", target=url, detail="\n".join(detail),
                raw_file="wpscan.json"))
            add_vulns(core, version)

        # Themes and plugins
        components = 0
        theme = data.get("main_theme")
        items = []
        if isinstance(theme, dict):
            items.append(("Theme", theme))
        for kind, key in (("Plugin", "plugins"), ("Theme", "themes")):
            for item in (data.get(key) or {}).values() if isinstance(data.get(key), dict) else []:
                if isinstance(item, dict) and not (kind == "Theme" and isinstance(theme, dict)
                                                   and item.get("slug") == theme.get("slug")):
                    items.append((kind, item))
        for kind, item in items:
            components += 1
            slug = str(item.get("slug") or "?")
            number = _version(item)
            name = f"{kind}: {slug}" + (f" {number}" if number else " (version unknown)")
            detail = [f"Location: {item.get('location', '')}"]
            if item.get("latest_version"):
                detail.append(f"Latest version: {item['latest_version']}")
            if item.get("outdated"):
                detail.append("Outdated: yes")
            if item.get("directory_listing"):
                detail.append("Directory listing: enabled")
            if item.get("error_log_url"):
                detail.append(f"Error log: {item['error_log_url']}")
            findings.append(FindingData(
                title=name + (" (outdated)" if item.get("outdated") else ""), severity="info", target=url,
                detail="\n".join(detail), raw_file="wpscan.json"))
            add_vulns(f"{kind} {slug}" + (f" {number}" if number else ""), item)

        # Timthumbs carry vulnerabilities too
        for thumb_url, item in (data.get("timthumbs") or {}).items() if isinstance(data.get("timthumbs"), dict) else []:
            findings.append(FindingData(title=f"Timthumb found: {thumb_url}"[:240], severity="unrated", target=url,
                                        detail=f"Version: {_version(item) or 'unknown'}", raw_file="wpscan.json"))
            add_vulns(f"Timthumb {thumb_url}", item)

        # Interesting findings (headers, XML-RPC, readme, directory listing, ...)
        interesting = 0
        for item in data.get("interesting_findings") or []:
            if not isinstance(item, dict):
                continue
            interesting += 1
            kind = str(item.get("type") or "")
            detail = [f"URL: {item.get('url', '')}", f"Type: {kind}", f"Found by: {item.get('found_by', '')}",
                      f"Confidence: {item.get('confidence', '')}%"]
            detail += [f"  {e}" for e in item.get("interesting_entries") or []]
            refs = item.get("references") or {}
            for links in refs.values() if isinstance(refs, dict) else []:
                detail += [f"Reference: {link}" for link in (links if isinstance(links, list) else [links])][:6]
            findings.append(FindingData(
                title=str(item.get("to_s") or kind or "Interesting finding")[:240],
                severity="unrated" if kind in NOTABLE_TYPES else "info", target=url, detail="\n".join(detail),
                raw_file="wpscan.json"))

        # Backups, exports and media found by enumeration
        for key, label in (("config_backups", "Config backup found"), ("db_exports", "Database export found"),
                           ("backup_folders", "Backup folder found")):
            for found_url in (data.get(key) or {}) if isinstance(data.get(key), dict) else []:
                findings.append(FindingData(title=f"{label}: {found_url}"[:240], severity="unrated", target=url,
                                            detail=f"URL: {found_url}", raw_file="wpscan.json"))
        medias = data.get("medias") or {}
        if isinstance(medias, dict) and medias:
            findings.append(FindingData(title=f"{len(medias)} media file(s) enumerated", severity="info", target=url,
                                        detail="\n".join(medias), raw_file="wpscan.json"))

        # Users
        users = data.get("users") or {}
        if isinstance(users, dict) and users:
            lines = [f"{login} (id {info.get('id')}, found by {info.get('found_by', '')})"
                     if isinstance(info, dict) else login for login, info in users.items()]
            findings.append(FindingData(title=f"{len(users)} WordPress user(s) enumerated", severity="unrated",
                                        target=url, detail="\n".join(lines), raw_file="wpscan.json"))

        # Without an API token WPScan lists no vulnerabilities: say so, so a clean result isn't misread.
        api = data.get("vuln_api") or {}
        api_note = ""
        if isinstance(api, dict) and (api.get("error") or api.get("http_error") or api.get("parse_error")):
            api_note = str(api.get("error") or api.get("http_error") or api.get("parse_error")).strip()
            findings.append(FindingData(
                title="WPScan vulnerability data not included", severity="info", target=url,
                detail=api_note + "\nSet WPSCAN_API_TOKEN, or api_token in ~/.wpscan/scan.yml, and run again.",
                raw_file="wpscan.json"))

        parts = [core or "WordPress version not identified", f"{components} theme(s)/plugin(s)",
                 f"{vulns} known vulnerability(ies)", f"{interesting} interesting finding(s)"]
        if isinstance(users, dict) and users:
            parts.append(f"{len(users)} user(s)")
        summary = ", ".join(parts)
        if api_note:
            summary += " (no vulnerability data: no API token)" if "API Token" in api_note else \
                       " (vulnerability data unavailable: check the raw output)"
        return ParseResult("ok", summary, findings)


module = WpscanModule()
