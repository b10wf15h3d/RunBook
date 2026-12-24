"""Printers: flag an exposed network printing service and grab whatever banner it offers.

Offered the services Nmap identified as jetdirect (raw 9100), printer (LPD 515), ipp (631) or lpd. The
banner script is prefixed with "+" so it runs whatever the port number, and accepts_guessed is set
because Nmap usually names these from the port table.

Nmap has no dedicated PJL/PostScript script in its default set, so this module confirms the exposure and
captures the connect banner; the deep checks (PJL file access, job capture, settings changes via raw
9100) are a manual follow-up with PRET. A raw print port is flagged low because it is commonly
unauthenticated and abusable; IPP and LPD are flagged info.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args

BANNER = "banner"

# Per nmap service name: (severity, short label, guidance added to the finding).
KINDS = {
    "jetdirect": ("low", "Raw print port (JetDirect/PJL) exposed",
                  "Raw port 9100 accepts print jobs with no authentication. On many devices PJL and "
                  "PostScript can read and write the printer's filesystem, capture or alter other users' "
                  "jobs, and change settings or the display. Test with PRET (pret.py <host> pjl)."),
    "printer":   ("info", "LPD print service exposed",
                  "An LPD (line printer daemon, port 515) service is reachable. It can usually be printed "
                  "to without authentication and may leak queue and job information."),
    "lpd":       ("info", "LPD print service exposed",
                  "An LPD (line printer daemon, port 515) service is reachable. It can usually be printed "
                  "to without authentication and may leak queue and job information."),
    "ipp":       ("info", "IPP print service exposed",
                  "An IPP (Internet Printing Protocol, port 631) service is reachable. Its CUPS web "
                  "interface and get-printer-attributes often expose printer details and queued jobs; "
                  "check the admin interface and whether it requires authentication."),
}


class PrinterModule(Module):
    id = "printer"
    name = "Printer"
    description = "Flags an exposed JetDirect, IPP or LPD printing service and grabs its banner."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("jetdirect", "printer", "ipp", "lpd")
    service_label = "Printer"
    accepts_guessed = True
    family = "printers"
    order = 61
    expected_flags = ("-sT", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("timing", "Timing", [
                Choice("T2", "Polite (-T2)"),
                Choice("T3", "Normal (-T3)"),
            ], default="T2", help="Grabs the connect banner only. Read-only."),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The Printer module needs a host:port service target")
        return ["nmap", "-sT", "-sV", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                "--script", "+" + BANNER, "-oX", "printer.xml", "-oN", "printer.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "printer.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"printer.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("printer.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("printer.xml is incomplete (the scan did not finish)")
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

        service = port.find("service")
        name = (service.get("name", "") if service is not None else "").lower()
        product = (service.get("product") or "") if service is not None else ""
        version = (service.get("version") or "") if service is not None else ""
        outputs = {s.get("id"): (s.get("output") or "").strip() for s in port.findall("script")}
        banner = outputs.get(BANNER, "")

        # Choose the message by the service name, falling back to the usual port numbers.
        kind = KINDS.get(name) or KINDS.get({9100: "jetdirect", 515: "printer", 631: "ipp"}.get(port_number or 0, ""))
        severity, title, guidance = kind or ("info", "Print service exposed",
                                             "A network printing service is reachable.")

        findings: list[FindingData] = []
        device = " ".join(p for p in (product, version) if p)
        detail = guidance
        if device:
            detail += f"\n\nIdentified as: {device}"
        if banner:
            detail += f"\n\nBanner:\n{banner}"
        findings.append(FindingData(title, severity, target, detail, "printer.txt"))

        parts = [title]
        if device:
            parts.append(device[:40])
        return ParseResult("ok", "; ".join(parts), findings)


module = PrinterModule()
