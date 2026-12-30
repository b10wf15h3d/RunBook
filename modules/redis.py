"""Redis: Nmap's Redis scripts against one database service: server info and
unauthenticated access check.

Offered the services Nmap identified as redis (usually TCP 6379). The scripts are prefixed
with "+" so they run on the identified port whatever its number.

redis-info prints nothing both when the server asks for a password and when it never answers, so
RunBook's own small script (tools/nse/runbook-redis-auth.nse) sends INFO too and prints the reply.

Findings:
- A server that asks for a password, or refuses remote clients, is recorded as info. No usable answer
  means nothing was checked, and the job is not shown as a result.
- redis-info retrieves the Redis server version, OS, memory usage, connected clients,
  and configuration details. Unauthenticated access to redis-info is flagged as unrated
  (the server accepts commands without a password).
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args

REDIS_INFO = "redis-info"
AUTH_SCRIPT = "runbook-redis-auth"
AUTH_SCRIPT_PATH = Path(__file__).resolve().parent.parent / "tools" / "nse" / f"{AUTH_SCRIPT}.nse"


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
            Option("timing", "Timing", [
                Choice("T2", "Polite (-T2)"),
                Choice("T3", "Normal (-T3)"),
            ], default="T2"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The Redis module needs a host:port service target")
        return ["nmap", "-sT", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                "--script", f"+{REDIS_INFO},+{AUTH_SCRIPT_PATH}",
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
        reply = outputs.get(AUTH_SCRIPT, "")      # "reply: <first line>" or "no reply: <why>"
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
        elif reply.startswith(("reply: $", "reply: +")):
            add("Redis: unauthenticated access", "high",
                f"{reply}\n\nThe server answered INFO without a password, though redis-info returned no details.")
            parts.append("NO AUTH")
        elif reply.startswith(("reply: -NOAUTH", "reply: -ERR operation not permitted")):
            add("Redis: password required", "info", f"{reply}\n\nThe server asked for a password before answering.")
            parts.append("password required")
        elif reply.startswith("reply: -DENIED"):
            add("Redis: remote clients refused", "info",
                f"{reply}\n\nThe server is in protected mode: it has no password, and refuses clients on other "
                "machines.")
            parts.append("refused by protected mode")
        else:
            why = reply or "the scripts printed nothing"
            return ParseResult("empty", f"Not checked: Redis gave no usable answer ({why}). Check it by hand.")

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = RedisModule()
