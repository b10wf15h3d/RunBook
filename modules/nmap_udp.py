"""Nmap UDP: UDP port and service discovery, for External infrastructure engagements.

UDP scans need raw sockets. The preferred method is giving nmap the capabilities it needs once
(setup.sh --nmap-caps or Tool check), so the command includes --privileged and nmap uses them.
When capabilities aren't set (e.g. after an nmap update), RunBook falls back to sudo -n nmap,
which works when the sudoers rule from setup.sh --sudo-rule is in place. If neither method is
available the panel says so and Run is disabled.

UDP is slow (hosts rate-limit the ICMP replies that show a port is closed), so the port choices are
limited: no "all ports". Production targets default to the top 20 ports and polite timing.

A UDP port that doesn't reply is "open|filtered": it may be open, or a firewall may drop the probe.
Those are listed in one finding but not recorded as services, so they're never offered to other
tools. Ports that replied, or that service detection identified, are recorded as UDP services.
"""
from __future__ import annotations

from modules.base import Choice, Context, Option
from modules.nmap import (RAW_BLOCKED, SCRIPTS_OPTION, NmapModule, nmap_needs_sudo,
                          raw_sockets_available, sudo_nmap_available)

# DNS, DHCP, TFTP, RPC, NTP, NetBIOS, SNMP, IKE, IPMI, MS-SQL browser, OpenVPN, SSDP, NAT-T, SIP, mDNS, memcached
COMMON_UDP = "53,67,69,111,123,137,161,500,623,1194,1434,1900,4500,5060,5353,11211"


class NmapUdpModule(NmapModule):
    id = "nmap-udp"
    name = "Nmap UDP"
    description = "UDP port and service discovery: DNS, SNMP, NTP, IKE and more. Slow; needs nmap's capabilities."
    order = 11
    engagement_types = ("infra",)
    expected_flags = ("-sU", "-sV", "-sC", "--version-light", "-Pn", "--top-ports", "--open", "-oX", "-oN", "--privileged")
    xml_file, text_file = "nmap-udp.xml", "nmap-udp.txt"

    def options(self) -> list[Option]:
        return [
            Option("ports", "Ports", [
                Choice("top20", "Top 20 UDP ports"),
                Choice("common", "Common UDP services (DNS, NTP, SNMP, IKE, IPMI, SIP and more)"),
                Choice("top100", "Top 100 UDP ports"),
                Choice("top1000", "Top 1000 UDP ports (very slow)"),
            ], default="top100", production_default="top20"),
            Option("version", "Service detection", [
                Choice("light", "Light (-sV --version-light)"),
                Choice("full", "Full (-sV, slower)"),
                Choice("off", "Off"),
            ], default="light",
               help="Identifies services and turns silent ports that answer a service probe into open ports"),
            Option("timing", "Timing", [
                Choice("T2", "Polite (-T2)"),
                Choice("T3", "Normal (-T3)"),
                Choice("T4", "Aggressive (-T4)"),
            ], default="T3", production_default="T2"),
            SCRIPTS_OPTION,
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        use_sudo = nmap_needs_sudo()
        cmd = ["sudo", "-n", "nmap"] if use_sudo else ["nmap"]
        cmd += ["-sU"]
        if not use_sudo:
            cmd.append("--privileged")
        cmd.append("-Pn")
        if opts["version"] != "off":
            cmd.append("-sV")
            if opts["version"] == "light":
                cmd.append("--version-light")
        if opts["scripts"] == "on":
            cmd.append("-sC")
        cmd.append(f"-{opts['timing']}")
        if opts["ports"] == "common":
            cmd += ["-p", COMMON_UDP]
        else:
            cmd += ["--top-ports", opts["ports"][3:]]
        return cmd + ["--open", "-oX", self.xml_file, "-oN", self.text_file, target]

    def blocked(self, opts: dict[str, str]) -> list[str]:
        if not raw_sockets_available() and not sudo_nmap_available():
            return ["A UDP scan " + RAW_BLOCKED]
        return []


module = NmapUdpModule()
