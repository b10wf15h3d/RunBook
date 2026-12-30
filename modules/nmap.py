"""Nmap: port and service discovery. Web services it finds become targets for the web modules."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from modules.base import (Choice, Context, Coverage, FindingData, Module, Option, ParseError,
                          ParseResult, ServiceData)

WEB_PORTS = "80,443,8000,8008,8080,8081,8443,8888,9000,9443"

# Prints how far the scan has got and each open port as it's found, so a long scan doesn't look stuck.
# Not --stats-every: Nmap ignores it without a controlling terminal, which RunBook's jobs don't have.
PROGRESS = ["-v"]

# SYN (-sS) and UDP (-sU) scans need raw sockets. RunBook runs as a normal user, so nmap is given the
# capabilities instead (setup.sh or Tool check: setcap CAPABILITIES <nmap>). With them, nmap still
# refuses these scans unless it's told it's privileged, so those commands include --privileged.
# When capabilities aren't set (e.g. after an nmap update), RunBook falls back to sudo -n nmap,
# which works only when the sudoers rule includes nmap (setup.sh --sudo-nmap: it amounts to full root).
CAPABILITIES = "cap_net_raw,cap_net_admin,cap_net_bind_service+eip"
RAW_BLOCKED = ("needs raw socket access. Set nmap's capabilities from the Tool check page "
               "(or bash setup.sh --nmap-caps). bash setup.sh --sudo-nmap lets RunBook use sudo instead, but "
               "that amounts to giving your user root without a password.")
_raw_cache: dict = {"at": 0.0, "value": None}
_sudo_cache: dict = {"at": 0.0, "value": None}

# Nmap's default scripts (-sC). Their output is added to each open port's finding. These clear
# issues also get their own finding, unrated for you to rate. The strings are the scripts' own output.
#
# FRAGILITY: detection is an exact substring match against each script's human-readable output, which
# the Nmap project can reword between releases (unlike renamed command-line flags, which the Tool check
# page catches via expected_flags, a reworded script string fails silently — the issue just stops being
# flagged). Every entry below is pinned by tests/test_nmap_scripts.py (test_script_issue_rules_are_pinned),
# captured against the Nmap version named in that file. When bumping the supported Nmap, re-capture the
# output and update both the strings here and the fixtures there.
SCRIPT_ISSUES = (
    ("ftp-anon", "Anonymous FTP login allowed", "Anonymous FTP login allowed"),
    ("http-git", "Git repository found", "Git repository exposed over HTTP (.git)"),
    ("dns-recursion", "Recursion appears to be enabled", "DNS recursion enabled (open resolver)"),
    ("smb2-security-mode", "not required", "SMB signing not required"),
    ("smb2-security-mode", "Message signing is disabled", "SMB signing disabled"),
    ("smb-security-mode", "message_signing: disabled", "SMB signing disabled (SMBv1)"),
    ("ssl-known-key", "Found in ", "TLS certificate uses a publicly known private key"),
)
# Not scripts: -sV's raw responses for services it couldn't name. Shown in nmap.txt, not as findings.
NOT_SCRIPTS = ("fingerprint-strings",)


def script_issues(script_id: str, output: str) -> list[str]:
    titles = [title for sid, text, title in SCRIPT_ISSUES if sid == script_id and text in output]
    if script_id == "ssl-cert":
        from datetime import datetime
        after = re.search(r"Not valid after:\s*(\d{4}-\d{2}-\d{2})T?(\d{2}:\d{2}:\d{2})?", output)
        before = re.search(r"Not valid before:\s*(\d{4}-\d{2}-\d{2})", output)
        today = datetime.now().strftime("%Y-%m-%d")
        if after and after[1] < today:
            titles.append(f"TLS certificate expired ({after[1]})")
        if before and before[1] > today:
            titles.append(f"TLS certificate not valid yet (from {before[1]})")
    return titles


def scripts_of(element) -> list[tuple[str, str]]:
    return [(sc.get("id", ""), (sc.get("output") or "").strip()) for sc in element.findall("script")
            if sc.get("id") not in NOT_SCRIPTS]


def nmap_path() -> str:
    """The real nmap binary (capabilities are set on the file itself, not on a symlink)."""
    found = shutil.which("nmap")
    return os.path.realpath(found) if found else ""


def clear_raw_cache() -> None:
    _raw_cache["value"] = None


def clear_sudo_cache() -> None:
    _sudo_cache["value"] = None


def raw_sockets_available() -> bool:
    """Can nmap open raw sockets: running as root, or nmap has the capabilities? Cached for 30 seconds."""
    if os.geteuid() == 0:
        return True
    if _raw_cache["value"] is not None and time.time() - _raw_cache["at"] < 30:
        return _raw_cache["value"]
    value = False
    path, getcap = nmap_path(), shutil.which("getcap") or "/usr/sbin/getcap"
    if path and os.path.exists(getcap):
        try:
            out = subprocess.run([getcap, path], capture_output=True, text=True, timeout=10).stdout
            value = "cap_net_raw" in out and "cap_net_admin" in out
        except (OSError, subprocess.TimeoutExpired):
            value = False
    _raw_cache.update(at=time.time(), value=value)
    return value


def sudo_nmap_available() -> bool:
    """Can we run 'sudo -n nmap' without a password? Cached for 30 seconds.

    This is the fallback when nmap's capabilities aren't set (e.g. after an apt upgrade).
    Only a sudoers rule that includes nmap (setup.sh --sudo-nmap) allows it.
    """
    if os.geteuid() == 0:
        return True
    if _sudo_cache["value"] is not None and time.time() - _sudo_cache["at"] < 30:
        return _sudo_cache["value"]
    value = False
    if shutil.which("sudo") and shutil.which("nmap"):
        try:
            # sudo -n -l <cmd> checks whether the user can run <cmd> without a password.
            result = subprocess.run(["sudo", "-n", "-l", "nmap"],
                                    capture_output=True, text=True, timeout=10,
                                    stdin=subprocess.DEVNULL)
            value = result.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            value = False
    _sudo_cache.update(at=time.time(), value=value)
    return value


def nmap_needs_sudo() -> bool:
    """True when nmap lacks capabilities but sudo is available — commands should be prefixed with sudo."""
    return not raw_sockets_available() and sudo_nmap_available()


def ipv6_args(host: str) -> list[str]:
    """nmap refuses an IPv6 target unless it's told to use IPv6 with -6. A hostname or IPv4
    address needs nothing. Without this, an IPv6 target parses fine, scans nothing, and is
    reported as "0 hosts up" — a clean result for a host that was never scanned."""
    return ["-6"] if ":" in host else []


def udp_scan_command() -> list[str]:
    """The start of an nmap UDP scan command. Without capabilities, but with the sudo rule, it uses sudo."""
    return ["sudo", "-n", "nmap", "-sU"] if nmap_needs_sudo() else ["nmap", "-sU", "--privileged"]


def udp_blocked() -> list[str]:
    """Why a UDP scan can't run (for Module.blocked), or nothing if it can."""
    return [] if raw_sockets_available() or sudo_nmap_available() else ["A UDP scan " + RAW_BLOCKED]


def _is_web(name: str, tls: bool) -> bool:
    name = name.lower()
    return name.startswith("http") or name in ("ssl/http", "https") or (tls and "http" in name)


SCRIPTS_OPTION = Option("scripts", "Default scripts", [
    Choice("on", "On (-sC)"),
    Choice("off", "Off"),
], default="on", help="Nmap's default scripts: safe checks such as TLS certificates, anonymous FTP, SSH host keys, "
                      "SMB signing and SNMP. ftp-anon logs in anonymously; the SNMP scripts try the community 'public'.")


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
    expected_flags = ("-sT", "-sS", "-sV", "-sC", "-Pn", "--top-ports", "--open", "-v", "-oX", "-oN", "--privileged")
    xml_file, text_file = "nmap.xml", "nmap.txt"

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
                Choice("sS", "SYN (-sS, needs nmap's capabilities)"),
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
            ], default="T3", help="Polite waits 0.4 seconds between probes to a host, and is about 10 times slower on "
                                  "hosts that drop packets"),
            SCRIPTS_OPTION,
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        needs_raw = opts["scan"] == "sS"
        use_sudo = needs_raw and nmap_needs_sudo()
        cmd = ["sudo", "-n", "nmap"] if use_sudo else ["nmap"]
        cmd.append(f"-{opts['scan']}")
        if needs_raw and not use_sudo:
            cmd.append("--privileged")
        if opts["version"] == "on":
            cmd.append("-sV")
        if opts["scripts"] == "on":
            cmd.append("-sC")
        if opts["ping"] == "skip":
            cmd.append("-Pn")
        cmd += ipv6_args(target)
        cmd.append(f"-{opts['timing']}")
        if opts["ports"] == "web":
            cmd += ["-p", WEB_PORTS]
        elif opts["ports"] == "all":
            cmd.append("-p-")
        else:
            cmd += ["--top-ports", "1000"]
        cmd += PROGRESS + ["--open", "-oX", "nmap.xml", "-oN", "nmap.txt", target]
        return cmd

    def notes(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        if opts.get("timing") != "T2":
            return []
        if opts.get("ports") == "all":
            return ["Polite timing with all ports takes at least 7 hours a host: 65,535 ports, 0.4 seconds apart."]
        if "/" in target and opts.get("ports") == "top1000":
            return ["Polite timing is slow on a network: allow about 35 minutes for each address that drops packets, "
                    "one after another."]
        return []

    def blocked(self, opts: dict[str, str]) -> list[str]:
        if opts.get("scan") == "sS" and not raw_sockets_available() and not sudo_nmap_available():
            return ["A SYN scan " + RAW_BLOCKED + " Or use a TCP connect scan."]
        return []

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        name = self.xml_file
        text = self.read_text(folder, name)
        problem = ""                  # why this isn't a complete scan
        try:
            root = ET.fromstring(text)
        except ET.ParseError as exc:
            root = _finished_hosts(text)
            if root is None:
                raise ParseError(f"{name} is not valid XML ({exc})") from exc
            problem = "the scan didn't finish"
        if root.tag != "nmaprun":
            raise ParseError(f"{name} is not Nmap XML output")
        ending = root.find("runstats/finished")
        if ending is None:
            problem = "the scan didn't finish"
        elif ending.get("exit") == "error":
            problem = "Nmap stopped with an error" + (f" ({ending.get('errormsg')})" if ending.get("errormsg") else "")
        if problem and root.find("host") is None:
            raise ParseError(f"{name} has no results: {problem}")
        totals = root.find("runstats/hosts")
        if not problem and totals is not None and totals.get("up") == "0":
            warning = re.search(r"Failed to resolve [^\n]*|WARNING: No targets [^\n]*", self.console(folder))
            why = (f" Nmap said: {warning[0].strip()}" if warning else "" if totals.get("total") == "0" else
                   " No host answered Nmap's ping. If you know it's up, choose \"Skip host discovery\".")
            return ParseResult("empty", f"No hosts were scanned, so nothing was tested.{why}")
        no_response: list[str] = []   # UDP ports that didn't answer: open|filtered
        issues = 0                    # issues flagged from default script output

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
                if state is not None and state.get("state") == "open|filtered":
                    svc_el = port.find("service")
                    guess = svc_el.get("name", "") if svc_el is not None else ""
                    no_response.append(f"{label} {port.get('portid')}/{port.get('protocol')}"
                                       + (f" (often {guess})" if guess else ""))
                    continue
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
                scripts = scripts_of(port)
                if scripts:
                    detail = (detail or "No service details") + "\n\nScripts:\n" + "\n".join(
                        f"{sid}:\n" + "\n".join(f"  {line}" for line in out.splitlines()) for sid, out in scripts)
                findings.append(FindingData(
                    title=f"Open port {portid}/{protocol}: {name or 'unknown'}" + (" (web)" if url else ""),
                    severity="info", target=label, detail=detail or "No service details", raw_file=self.text_file,
                ))
                for sid, out in scripts:
                    for title in script_issues(sid, out):
                        issues += 1
                        findings.append(FindingData(
                            title=f"{title} ({portid}/{protocol})", severity="unrated", target=label,
                            detail=f"Nmap script {sid}:\n{out}", raw_file=self.text_file))
            host_scripts = scripts_of(host.find("hostscript")) if host.find("hostscript") is not None else []
            if host_scripts:
                findings.append(FindingData(
                    title=f"Nmap host scripts: {', '.join(sid for sid, _ in host_scripts)}", severity="info",
                    target=label, raw_file=self.text_file,
                    detail="\n".join(f"{sid}:\n" + "\n".join(f"  {l}" for l in out.splitlines())
                                     for sid, out in host_scripts)))
                for sid, out in host_scripts:
                    for title in script_issues(sid, out):
                        issues += 1
                        findings.append(FindingData(title=title, severity="unrated", target=label,
                                                    detail=f"Nmap script {sid}:\n{out}", raw_file=self.text_file))

        # With --open, Nmap leaves out hosts that had no open ports, so count hosts from its run statistics.
        stats = root.find("runstats/hosts")
        if stats is not None and str(stats.get("up", "")).isdigit():
            hosts_up = int(stats.get("up"))
        web = sum(1 for s in services if s.url)
        if problem:
            hosts_up = len(root.findall("host"))
        summary = f"{hosts_up} host(s) up, {len(services)} open port(s), {web} web service(s)"
        if issues:
            summary += f", {issues} issue(s) from scripts"
        if no_response:
            # Not services: no reply can mean open (and silent) or filtered. They're listed, not offered to tools.
            findings.append(FindingData(
                title=f"{len(no_response)} port(s) didn't answer (open|filtered)", severity="info", target=target,
                detail="No response, so Nmap can't tell whether these are open or filtered. They aren't offered "
                       "to other tools.\n" + "\n".join(f"  {p}" for p in no_response), raw_file=self.text_file))
            summary += f", {len(no_response)} open|filtered (no response)"
        if problem:
            return ParseResult("partial", f"Partial: {problem}, so only the hosts Nmap had finished are here. {summary}",
                               findings, services)
        return ParseResult("ok", summary, findings, services, coverage=_coverage(root, bool(no_response)))


def _finished_hosts(text: str) -> ET.Element | None:
    """The hosts Nmap had finished writing when its XML was cut short, or None if there are none."""
    parser = ET.XMLPullParser(("start", "end"))
    root, stack = None, []
    try:
        parser.feed(text)
    except ET.ParseError:
        pass
    done = []
    try:
        for event, element in parser.read_events():
            if event == "start":
                root = element if root is None else root
                stack.append(element)
            else:
                stack.pop()
                if element.tag == "host" and stack == [root]:
                    done.append(element)
    except ET.ParseError:       # raised here once everything before the break has been read
        pass
    if root is None or not done:
        return None
    result = ET.Element(root.tag)
    result.extend(done)
    return result


def _coverage(root: ET.Element, silent_udp: bool) -> Coverage | None:
    """Which ports a complete scan covered, and the hosts it couldn't reach. None if Nmap didn't say.
    Silent (open|filtered) UDP ports might still be open, so a scan with any doesn't count for UDP."""
    silent_udp = silent_udp or any(e.get("state") == "open|filtered" for e in root.iter("extraports"))
    ports: dict[str, list[tuple[int, int]]] = {}
    for info in root.findall("scaninfo"):
        protocol = info.get("protocol", "")
        if protocol == "udp" and silent_udp:
            continue
        for part in filter(None, info.get("services", "").split(",")):
            first, _, last = part.partition("-")
            ports.setdefault(protocol, []).append((int(first), int(last or first)))
    unreachable = set()
    for host in root.findall("host"):
        status = host.find("status")
        if (status is not None and status.get("state") != "up") or host.get("timedout") == "true":
            unreachable |= {a.get("addr", "").lower() for a in host.findall("address")}
            unreachable |= {h.get("name", "").lower() for h in host.findall("hostnames/hostname")}
    down = root.find("runstats/hosts")
    if down is None or not down.get("down", "").isdigit() or (int(down.get("down")) and not unreachable):
        return None         # some hosts were down, and Nmap didn't say which
    return Coverage(ports, unreachable) if ports else None


module = NmapModule()
