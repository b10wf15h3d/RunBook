"""VPN appliances: SSL-VPN gateway fingerprinting, and OpenVPN / PPTP / L2TP detection.

ike-scan covers IKE (IPsec) gateways. This module covers the rest of the family the review flagged:
- SSL-VPN web gateways (Fortinet, Pulse/Ivanti, Citrix/NetScaler, Palo Alto GlobalProtect, Cisco
  AnyConnect, SonicWall) on their appliance ports, fingerprinted from the TLS certificate and page title.
- OpenVPN, PPTP and L2TP services Nmap identifies.

It's offered the services Nmap named openvpn, pptp or l2tp, and the common SSL-VPN appliance ports
(service_ports, with accepts_guessed). It does NOT claim port 443 — a plain HTTPS site there is the web
tools' and testssl.sh's job; a 443 SSL-VPN is identified from the certificate those already fetch. It
runs a safe, read-only Nmap probe (-sV plus ssl-cert and http-title) and reports what it found; it
doesn't attempt authentication or exploit any appliance CVE.

Findings:
- A recognised SSL-VPN appliance is reported as unrated with the vendor, so the tester can check that
  appliance's advisories (this product class has had many pre-auth CVEs). An unrecognised appliance on a
  VPN port is info, with the certificate and title for identification.
- OpenVPN / PPTP / L2TP services are reported as info (the endpoint is reachable); PPTP is additionally
  noted because its MS-CHAPv2 authentication is considered broken.

Not captured from a real run: the parser reads Nmap's -sV fields and the ssl-cert / http-title output;
check the first job's results against the raw vpn-appliance.txt.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args

# Vendor name: substrings that identify it in a TLS certificate subject/issuer or an HTTP title.
VENDORS = {
    "Fortinet FortiGate SSL-VPN": ("fortinet", "fortigate", "fgt_", "sslvpn"),
    "Pulse Secure / Ivanti Connect Secure": ("pulse secure", "ivanti", "pulsesecure", "neoteris"),
    "Citrix Gateway / NetScaler": ("citrix", "netscaler", "ns-vpn", "nsgateway"),
    "Palo Alto GlobalProtect": ("globalprotect", "palo alto", "paloalto"),
    "Cisco AnyConnect / ASA": ("anyconnect", "cisco ssl vpn", " asa ", "cisco adaptive security"),
    "SonicWall": ("sonicwall", "sonicos"),
    "Check Point": ("check point", "checkpoint"),
}
# Appliance ports a plain web server almost never uses (so we don't grab every 443/8443 HTTPS site).
SSLVPN_PORTS = (10443, 4433)


class VpnApplianceModule(Module):
    id = "vpn-appliance"
    name = "VPN appliance"
    description = "SSL-VPN gateway fingerprinting (Fortinet/Pulse/Citrix/…) and OpenVPN/PPTP/L2TP detection."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("openvpn", "pptp", "l2tp")
    service_label = "VPN appliance"
    service_ports = SSLVPN_PORTS
    accepts_guessed = True
    family = "vpn"
    order = 71
    expected_flags = ("-sT", "-sV", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [Option("timing", "Timing", [Choice("T2", "Polite (-T2)"), Choice("T3", "Normal (-T3)")], default="T2")]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The VPN appliance module needs a host:port service target")
        return ["nmap", "-sT", "-sV", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                "--script", "+ssl-cert,+http-title", "-oX", "vpn-appliance.xml", "-oN", "vpn-appliance.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "vpn-appliance.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"vpn-appliance.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("vpn-appliance.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("vpn-appliance.xml is incomplete (the scan did not finish)")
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

        svc = port.find("service")
        name = (svc.get("name", "") if svc is not None else "").lower()
        product = " ".join(p for p in ((svc.get("product", ""), svc.get("version", "")) if svc is not None else ())
                           if p).strip()
        outputs = {s.get("id"): (s.get("output") or "").strip() for s in port.findall("script")}
        cert = outputs.get("ssl-cert", "")
        title = outputs.get("http-title", "")
        haystack = " ".join((name, product, cert, title)).lower()

        # OpenVPN / PPTP / L2TP services Nmap named.
        if "openvpn" in name:
            return ParseResult("ok", "OpenVPN endpoint", [FindingData(
                "OpenVPN endpoint detected", "info", target,
                f"Nmap identified an OpenVPN service.\n{product}".strip(), "vpn-appliance.txt")])
        if "pptp" in name:
            return ParseResult("ok", "PPTP endpoint", [FindingData(
                "PPTP VPN endpoint detected", "unrated", target,
                "A PPTP VPN endpoint answered. PPTP's MS-CHAPv2 authentication is considered broken and its "
                f"traffic is weakly protected; prefer a modern VPN.\n{product}".strip(), "vpn-appliance.txt")])
        if "l2tp" in name:
            return ParseResult("ok", "L2TP endpoint", [FindingData(
                "L2TP VPN endpoint detected", "info", target,
                f"Nmap identified an L2TP service.\n{product}".strip(), "vpn-appliance.txt")])

        vendor = next((v for v, keys in VENDORS.items() if any(k in haystack for k in keys)), "")
        detail_bits = [b for b in (f"Nmap -sV: {product}" if product else "",
                                   f"http-title: {title}" if title else "",
                                   f"ssl-cert:\n{cert}" if cert else "") if b]
        detail = "\n".join(detail_bits) or "No certificate or title was captured."
        if vendor:
            return ParseResult("ok", f"SSL-VPN: {vendor}", [FindingData(
                f"SSL-VPN appliance: {vendor}", "unrated", target,
                f"A {vendor} SSL-VPN gateway was fingerprinted from its certificate/title. This product class "
                "has had many pre-authentication vulnerabilities — check the appliance's version against the "
                f"vendor's security advisories.\n\n{detail}", "vpn-appliance.txt")])
        return ParseResult("ok", "Possible VPN appliance", [FindingData(
            "Possible VPN appliance", "info", target,
            "A service answered on a port commonly used by SSL-VPN appliances, but it wasn't recognised. "
            f"Identify it from the certificate and title:\n\n{detail}", "vpn-appliance.txt")])


module = VpnApplianceModule()
