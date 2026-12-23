"""Redis: Nmap's Redis scripts against one database service: server info and
unauthenticated access check.

Offered the services Nmap identified as redis (usually TCP 6379). The scripts are prefixed
with "+" so they run on the identified port whatever its number.

Findings:
- redis-info retrieves the Redis server version, OS, memory usage, connected clients,
  and configuration details. Unauthenticated access to redis-info is flagged as unrated
  (the server accepts commands without a password).
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

REDIS_INFO = "redis-info"

CHECK_SCRIPTS = {
    "all":     [REDIS_INFO],
    "safe":    [REDIS_INFO],
    "minimal": [REDIS_INFO],
}


class RedisModule(Module):
    id = "redis"
    name = "Redis"
    description = "Nmap's Redis scripts: server info and unauthenticated access detection."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("redis",)
    service_label = "Redis"
    family = "databases"
    order = 56
    expected_flags = ("-sT", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "Full: server info"),
                Choice("safe", "Safe: server info"),
                Choice("minimal", "Minimal: server info"),
            ], default="all", production_default="safe",
               help="The redis-info script is read-only and safe for production systems."),
            Option("timing", "Timing", [
                Choice("T2", "Polite (-T2)"),
                Choice("T3", "Normal (-T3)"),
            ], default="T3", production_default="T2"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The Redis module needs a host:port service target")
        scripts = ",".join("+" + s for s in CHECK_SCRIPTS[opts["checks"]])
        return ["nmap", "-sT", "-Pn", f"-{opts['timing']}", "-p", str(t.port), "--script", scripts,
                "-oX", "redis.xml", "-oN", "redis.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "redis.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"redis.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("redis.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("redis.xml is incomplete (the scan did not finish)")
        try:
            port_number = parse_target(target).port
        except ScopeError:
            port_number = None
        port = next((p for p in root.iter("port") if p.get("portid") == str(port_number)), None)
        if port is None:
            return ParseResult("empty", f"Nmap didn't report port {port_number}: nothing was tested. "
                               "Check the raw output.")
        state = port.find("state")
        if state is None or state.get("state") != "open":
            how = f"{state.get('state')} ({state.get('reason')})" if state is not None else "not open"
            return ParseResult("empty", f"Port {port_number} is {how}: nothing was tested.")

        outputs = {s.get("id"): (s.get("output") or "").strip() for s in port.findall("script")}
        findings: list[FindingData] = []
        parts: list[str] = []

        def add(title: str, severity: str, detail: str) -> None:
            findings.append(FindingData(title, severity, target, detail, "redis.txt"))

        # redis-info
        out = outputs.get(REDIS_INFO)
        if out is not None:
            # Extract key info
            info = {}
            for line in out.splitlines():
                line = line.strip()
                if ":" in line:
                    key, _, value = line.partition(":")
                    info[key.strip().lower()] = value.strip()

            version = info.get("redis_version", "")
            os_info = info.get("os", "")
            mode = info.get("redis_mode", "")
            connected = info.get("connected_clients", "")
            memory = info.get("used_memory_human", "")
            requirepass = info.get("requirepass", "")

            # If we got info back, Redis accepted our unauthenticated connection
            add("Redis: unauthenticated access", "high",
                f"redis-info:\n{out}\n\n"
                "The Redis server accepted an unauthenticated connection and returned "
                "server information. Redis without authentication allows an attacker to "
                "read and write all data, and potentially achieve remote code execution "
                "via CONFIG SET or MODULE LOAD.")
            parts.append("NO AUTH")

            # Version info
            title_parts = ["Redis server info"]
            if version:
                title_parts.append(f"v{version}")
                parts.append(f"v{version}")
            detail_lines = []
            if version:
                detail_lines.append(f"Version: {version}")
            if os_info:
                detail_lines.append(f"OS: {os_info}")
            if mode:
                detail_lines.append(f"Mode: {mode}")
            if connected:
                detail_lines.append(f"Connected clients: {connected}")
            if memory:
                detail_lines.append(f"Memory used: {memory}")

            if detail_lines:
                add(": ".join(title_parts), "info", "\n".join(detail_lines))
        elif not outputs:
            # No script output at all — might be auth-required
            add("Redis: authentication required or no response", "info",
                "The redis-info script returned no output. The server likely requires "
                "authentication (AUTH) or is not responding to Nmap's probe.")
            parts.append("auth required")

        if not findings:
            return ParseResult("empty", "No Redis results: the scripts didn't run or gave no answer. "
                               "Check the raw output.", findings)

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = RedisModule()
