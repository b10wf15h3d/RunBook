"""Nmap: port and service discovery. Web services it finds become targets for the web modules."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from modules.base import (Choice, Context, FindingData, Module, Option, ParseError,
                          ParseResult, ServiceData)

WEB_PORTS = "80,443,8000,8008,8080,8081,8443,8888,9000,9443"


def _is_web(name: str, tls: bool) -> bool:
    name = name.lower()
    return name.startswith("http") or name in ("ssl/http", "https") or (tls and "http" in name)


class NmapModule(Module):
    id = "nmap"
    name = "Nmap"
    description = "Port and service discovery. Web services found feed the other modules."
    binary = "nmap"
    target_type = "host"
    group = "discovery"
    supports_proxy = False
    order = 10
    apt_package = "nmap"
    expected_flags = ("-sT", "-sS", "-sV", "-Pn", "--top-ports", "--open", "-oX", "-oN")

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]


    def options(self) -> list[Option]:
        return [
            Option("ports", "Ports", [
                Choice("web", "Common web ports"),
                Choice("top1000", "Top 1000"),
                Choice("all", "All ports (slow)"),
            ], default="top1000"),
            Option("scan", "Scan type", [
                Choice("sT", "TCP connect (-sT, no root)"),
                Choice("sS", "SYN (-sS, needs root or capabilities)"),
            ], default="sT"),
            Option("version", "Service detection", [
                Choice("on", "On (-sV)"),
                Choice("off", "Off"),
            ], default="on"),
            Option("ping", "Host discovery", [
                Choice("skip", "Skip ping (-Pn)"),
                Choice("ping", "Ping first"),
            ], default="skip"),
            Option("timing", "Timing", [
                Choice("T2", "Polite (-T2)"),
                Choice("T3", "Normal (-T3)"),
                Choice("T4", "Aggressive (-T4)"),
            ], default="T3", production_default="T2"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        cmd = ["nmap", f"-{opts['scan']}"]
        if opts["version"] == "on":
            cmd.append("-sV")
        if opts["ping"] == "skip":
            cmd.append("-Pn")
        cmd.append(f"-{opts['timing']}")
        if opts["ports"] == "web":
            cmd += ["-p", WEB_PORTS]
        elif opts["ports"] == "all":
            cmd.append("-p-")
        else:
            cmd += ["--top-ports", "1000"]
        cmd += ["--open", "-oX", "nmap.xml", "-oN", "nmap.txt", target]
        return cmd

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        text = self.read_text(folder, "nmap.xml")
        try:
            root = ET.fromstring(text)
        except ET.ParseError as exc:
            raise ParseError(f"nmap.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("nmap.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("nmap.xml is incomplete (the scan did not finish)")

        findings: list[FindingData] = []
        services: list[ServiceData] = []
        hosts_up = 0
        for host in root.findall("host"):
            status = host.find("status")
            if status is not None and status.get("state") != "up":
                continue
            hosts_up += 1
            address = ""
            for addr in host.findall("address"):
                if addr.get("addrtype") in ("ipv4", "ipv6"):
                    address = addr.get("addr", "")
                    break
            user_name = ""
            ptr_name = ""
            for hn in host.findall("hostnames/hostname"):
                if hn.get("type") == "user" and not user_name:
                    user_name = hn.get("name", "")
                elif not ptr_name:
                    ptr_name = hn.get("name", "")
            display = (user_name or address).lower()
            label = f"{display} ({address})" if user_name and address and user_name != address else display

            for port in host.findall("ports/port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                protocol = port.get("protocol", "tcp")
                portid = int(port.get("portid", "0"))
                svc = port.find("service")
                name = product = version = extra = method = ""
                tls = False
                if svc is not None:
                    name = svc.get("name", "")
                    product = svc.get("product", "")
                    version = svc.get("version", "")
                    extra = svc.get("extrainfo", "")
                    method = svc.get("method", "")
                    tls = svc.get("tunnel") == "ssl" or name in ("https", "ssl/http", "https-alt")
                url = ""
                if protocol == "tcp" and _is_web(name, tls):
                    scheme = "https" if tls or name.startswith("https") else "http"
                    host_part = f"[{display}]" if ":" in display else display
                    default = (scheme == "http" and portid == 80) or (scheme == "https" and portid == 443)
                    url = f"{scheme}://{host_part}" + ("" if default else f":{portid}")
                services.append(ServiceData(display, portid, protocol, name, product, version, tls, url, method))
                detail = " ".join(p for p in (product, version, f"({extra})" if extra else "") if p)
                findings.append(FindingData(
                    title=f"Open port {portid}/{protocol}: {name or 'unknown'}" + (" (web)" if url else ""),
                    severity="info", target=label, detail=detail or "No service details", raw_file="nmap.txt",
                ))

        web = sum(1 for s in services if s.url)
        summary = f"{hosts_up} host(s) up, {len(services)} open port(s), {web} web service(s)"
        return ParseResult("ok", summary, findings, services)


module = NmapModule()
