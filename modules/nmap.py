"""Nmap: port and service discovery. Web services it finds become targets for the web modules."""
from __future__ import annotations

import ipaddress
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
    """The real nmap binary: capabilities are set on the program itself, not on a symlink or a script. Kali's
    /usr/bin/nmap is a script that starts /usr/lib/nmap/nmap."""
    found = shutil.which("nmap")
    path = os.path.realpath(found) if found else ""
    try:
        with open(path, "rb") as fh:
            start = fh.read(4096)
    except OSError:
        return path
    if start.startswith(b"#!"):
        for name in re.findall(rb"(?<![\w./-])/[\w./+-]*/nmap(?![\w./-])", start.split(b"\n", 1)[-1]):
            program = os.path.realpath(name.decode())
            if program != path and os.access(program, os.X_OK) and os.path.isfile(program):
                return program
    return path


# A UDP scan of one local port. It fails at once when nmap can't open a raw socket.
RAW_TEST = ["nmap", "--privileged", "-sU", "-Pn", "-n", "-p", "9", "127.0.0.1"]
RAW_CACHE_SECONDS = 600


def _file_id(path: str) -> tuple:
    """Changes when a file is replaced (an nmap update) or its capabilities are changed."""
    try:
        info = os.stat(path)
    except OSError:
        return ()
    return info.st_ino, info.st_mtime_ns, info.st_ctime_ns


def clear_raw_cache() -> None:
    _raw_cache["value"] = None


def clear_sudo_cache() -> None:
    _sudo_cache["value"] = None


def raw_sockets_available() -> bool:
    """Can nmap open raw sockets: running as root, or nmap has the capabilities? Found out by trying it, because
    where the capabilities are set differs between systems. Kept until nmap changes, or Recheck in Tool check."""
    if os.geteuid() == 0:
        return True
    program = _file_id(nmap_path())
    if (_raw_cache["value"] is not None and _raw_cache.get("program", program) == program
            and time.time() - _raw_cache["at"] < RAW_CACHE_SECONDS):
        return _raw_cache["value"]
    try:
        value = bool(program) and subprocess.run(RAW_TEST, capture_output=True, stdin=subprocess.DEVNULL,
                                                 timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        value = False
    _raw_cache.update(at=time.time(), value=value, program=program)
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
    expected_flags = ("-sT", "-sS", "-sV", "-sC", "-Pn", "--top-ports", "-v", "-oX", "-oN", "--privileged")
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
            Option("addresses", "Addresses of a hostname", [
                Choice("first", "The first only"),
                Choice("all", "All of them (--resolve-all)"),
            ], default="first", help="A name can have several addresses, each a different server. With the first only, "
                                     "the job lists the ones it left out. Check they're all in scope before scanning them."),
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
        if opts["addresses"] == "all" and _is_name(target):
            cmd.append("--resolve-all")
        cmd.append(f"-{opts['timing']}")
        if opts["ports"] == "web":
            cmd += ["-p", WEB_PORTS]
        elif opts["ports"] == "all":
            cmd.append("-p-")
        else:
            cmd += ["--top-ports", "1000"]
        # Not --open: it leaves out the filtered ports, which are what shows that a host never answered.
        cmd += PROGRESS + ["-oX", "nmap.xml", "-oN", "nmap.txt", target]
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
                   " No host answered Nmap's ping. If you know it's up, choose \"Skip ping (-Pn)\".")
            return ParseResult("empty", f"No hosts were scanned, so nothing was tested.{why}")
        no_response: list[str] = []   # UDP ports that didn't answer: open|filtered
        issues = 0                    # issues flagged from default script output

        findings: list[FindingData] = []
        services: list[ServiceData] = []
        by_port: dict[tuple, ServiceData] = {}
        addresses_of: dict[str, set[str]] = {}      # the addresses each name was scanned on
        for host in root.findall("host"):
            name, _, address = _host_label(host).partition(" (")
            addresses_of.setdefault(name, set()).add(address or name)
        silent: list[str] = []        # scanned with -Pn, and nothing at all came back
        hosts_up = 0
        for host in root.findall("host"):
            status = host.find("status")
            if status is not None and status.get("state") != "up":
                continue
            if not _answered(host) and (status is None or status.get("reason") == "user-set"):
                silent.append(_host_label(host))
                continue
            hosts_up += 1
            address = ""
            for addr in host.findall("address"):
                if addr.get("addrtype") in ("ipv4", "ipv6"):
                    address = addr.get("addr", "")
                    break
            user_name = next((hn.get("name", "") for hn in host.findall("hostnames/hostname")
                              if hn.get("type") == "user"), "")
            display = (user_name or address).lower()
            label = _host_label(host)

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
                # With --resolve-all, several addresses share one name. Tools are given name:port, so that's one
                # service, which records every address it was found on.
                same = by_port.get((display, portid, protocol))
                if same is None:
                    same = by_port[(display, portid, protocol)] = ServiceData(
                        display, portid, protocol, name, product, version, tls, url, method=method)
                    services.append(same)
                if address and address not in same.addresses and len(addresses_of.get(display, ())) > 1:
                    same.addresses.append(address)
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

        # Nmap leaves out hosts with nothing to say about them, so count hosts from its run statistics.
        stats = root.find("runstats/hosts")
        if stats is not None and str(stats.get("up", "")).isdigit():
            hosts_up = max(hosts_up, int(stats.get("up")) - len(silent))
        web = sum(1 for s in services if s.url)
        if problem:
            hosts_up = len(root.findall("host")) - len(silent)
        if silent and not hosts_up and not problem:
            who = silent[0] if len(silent) == 1 else f"any of the {len(silent)} addresses"
            return ParseResult("empty", f"No answer from {who}: every port scanned was filtered, so nothing was tested. "
                               "The host may be down, or a firewall may be blocking this machine.")
        summary = f"{hosts_up} host(s) up, {len(services)} open port(s), {web} web service(s)"
        if silent:
            summary += (f", {len(silent)} address(es) didn't answer on any port: {', '.join(silent[:5])}"
                        + (f" and {len(silent) - 5} more, listed in {self.text_file}" if len(silent) > 5 else ""))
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
        coverage = _coverage(root, bool(no_response))
        v4, v6 = self.addresses_left_out(folder)
        if v6:
            summary += f". Its IPv6 address(es) weren't scanned: {', '.join(v6[:5])}. Add them to scope to scan them"
        if v4:
            return ParseResult("partial", f"Partial: only one of its addresses was scanned. Not scanned: "
                               f"{', '.join(v4[:10])}. Choose \"All of them\" under \"Addresses of a hostname\" to "
                               f"scan them too. {summary}",
                               findings, services)
        return ParseResult("ok", summary, findings, services, coverage=coverage)

    def addresses_left_out(self, folder: Path) -> tuple[list[str], list[str]]:
        """(IPv4, IPv6) addresses of the target's name that Nmap says it didn't scan."""
        path = folder / self.text_file
        text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
        v4, v6 = [], []
        for listed in re.findall(r"^Other addresses for \S+ \(not scanned\): (.+)$", text, re.M):
            for item in re.split(r"[\s,]+", listed.strip()):
                try:
                    (v4 if ipaddress.ip_address(item).version == 4 else v6).append(item)
                except ValueError:
                    continue
        return list(dict.fromkeys(v4)), list(dict.fromkeys(v6))


def _is_name(target: str) -> bool:
    try:
        ipaddress.ip_network(target, strict=False)
    except ValueError:
        return True
    return False


def _answered(host: ET.Element) -> bool:
    """Did any scanned port reply? With -Pn, Nmap calls every address up. When a firewall drops everything, or
    nothing is there, every port is "filtered"."""
    states = [s.get("state") for s in host.findall("ports/port/state")]
    states += [e.get("state") for e in host.findall("ports/extraports")]
    return not states or any(state != "filtered" for state in states)


def _host_label(host: ET.Element) -> str:
    """name (address), or the address: how findings name the host."""
    address = next((a.get("addr", "") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), "")
    name = next((h.get("name", "") for h in host.findall("hostnames/hostname") if h.get("type") == "user"), "")
    display = (name or address).lower()
    return f"{display} ({address})" if name and address and name != address else display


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
    listed_down = False
    for host in root.findall("host"):
        status = host.find("status")
        is_down = status is not None and status.get("state") != "up"
        listed_down = listed_down or is_down
        # Every port filtered: the host is gone, or blocking us. What it had before may still be there.
        if is_down or host.get("timedout") == "true" or not _answered(host):
            unreachable |= {a.get("addr", "").lower() for a in host.findall("address")}
            unreachable |= {h.get("name", "").lower() for h in host.findall("hostnames/hostname")}
    down = root.find("runstats/hosts")
    if down is None or not down.get("down", "").isdigit() or (int(down.get("down")) and not listed_down):
        return None         # some hosts were down, and Nmap didn't say which
    return Coverage(ports, unreachable) if ports else None


module = NmapModule()
