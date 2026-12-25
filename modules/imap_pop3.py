"""IMAP and POP3: Nmap's capability and NTLM-info scripts against one mail-retrieval service.

Offered the services Nmap identified as imap, imaps, pop3 or pop3s (usually TCP 143/993 and 110/995).
The right scripts are chosen from the service: imap-capabilities / imap-ntlm-info for IMAP, and
pop3-capabilities / pop3-ntlm-info for POP3. Scripts are prefixed with "+" so they run on the
identified port whatever its number. testssl.sh covers the TLS itself; this module covers the
protocol's capabilities, STARTTLS and any NTLM information disclosure.

Findings:
- The advertised capabilities are reported as info.
- Plaintext login offered without STARTTLS/STLS on a cleartext port is flagged as unrated (credentials
  would cross the wire in the clear).
- NTLM info (domain, host and OS names some servers disclose to an unauthenticated NTLM handshake) is
  reported as info.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args

IMAP_PORTS = (143, 993)
POP3_PORTS = (110, 995)


def _is_pop3(service_name: str, port: int) -> bool:
    name = (service_name or "").lower()
    if "pop" in name:
        return True
    if "imap" in name:
        return False
    return port in POP3_PORTS   # fall back to the port when Nmap didn't name it


class ImapPop3Module(Module):
    id = "imap-pop3"
    name = "IMAP / POP3"
    description = "Nmap's IMAP/POP3 scripts: capabilities, STARTTLS and NTLM information disclosure."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("imap", "imaps", "pop3", "pop3s")
    service_label = "IMAP/POP3"
    family = "mail"
    order = 46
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
            raise ValueError("The IMAP/POP3 module needs a host:port service target")
        proto = "pop3" if _is_pop3(ctx.service_name, t.port) else "imap"
        scripts = ",".join("+" + s for s in (f"{proto}-capabilities", f"{proto}-ntlm-info"))
        return ["nmap", "-sT", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                "--script", scripts, "-oX", "imap-pop3.xml", "-oN", "imap-pop3.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "imap-pop3.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"imap-pop3.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("imap-pop3.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("imap-pop3.xml is incomplete (the scan did not finish)")
        try:
            t = parse_target(target)
            port_number = t.port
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
            findings.append(FindingData(title, severity, target, detail, "imap-pop3.txt"))

        caps_out = next((v for k, v in outputs.items() if k.endswith("-capabilities")), None)
        is_pop3 = any(k.startswith("pop3") for k in outputs) or (port_number in POP3_PORTS)
        proto = "POP3" if is_pop3 else "IMAP"
        implicit_tls = port_number in (993, 995)   # already TLS from the start
        if caps_out is not None:
            caps = caps_out.replace("\n", " ")
            low = caps.lower()
            add(f"{proto} capabilities", "info", f"capabilities:\n{caps_out}")
            parts.append(proto)
            starttls = "starttls" in low or "stls" in low
            plaintext_login = ("login" in low and "logindisabled" not in low) or "user" in low or "plain" in low
            if not implicit_tls and plaintext_login and not starttls:
                add(f"{proto}: plaintext login without STARTTLS", "unrated",
                    f"The {proto} service on a cleartext port advertises a plaintext login mechanism and does not "
                    f"advertise {'STLS' if is_pop3 else 'STARTTLS'}, so credentials would be sent unencrypted.\n\n"
                    f"capabilities:\n{caps_out}")
                parts.append("plaintext login")

        ntlm_out = next((v for k, v in outputs.items() if k.endswith("-ntlm-info")), None)
        if ntlm_out:
            add(f"{proto}: NTLM information disclosed", "info",
                f"The service answered an unauthenticated NTLM handshake with host and domain names:\n{ntlm_out}")
            parts.append("NTLM info")

        if not findings:
            return ParseResult("empty", "No IMAP/POP3 capabilities returned: the service may not have answered. "
                               "Check the raw output.", findings)
        return ParseResult("ok", "; ".join(parts), findings)


module = ImapPop3Module()
