"""ike-scan: IKE (Internet Key Exchange) VPN endpoint detection and fingerprinting.

Offered the UDP ports that answered and that Nmap named isakmp (usually 500), even if only from the port
number: Nmap rarely identifies IKE gateways, and ike-scan's first request does. ike-scan sends IKE phase-1
proposals to discover VPN concentrators, fingerprint the implementation, and check for
aggressive mode (which leaks the PSK hash).

The tool writes to stdout, so RunBook saves the raw terminal output as ike-scan.out.

Findings:
- Responsive IKE endpoint is reported as info (the VPN gateway is reachable).
- Aggressive mode supported is flagged as medium (the PSK hash can be captured and cracked).
- Implementation fingerprint (vendor ID) is reported as info.
"""
from __future__ import annotations

import re
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult


def transforms(aggressive: bool) -> list[str]:
    """The wider set, as ike-scan's attribute=value lists: 1 is the cipher (7 AES, 5 3DES), 14 its key length,
    2 the hash (4 SHA-256, 2 SHA-1, 1 MD5), 3 authentication (1 a pre-shared key, 3 RSA signatures) and
    4 the Diffie-Hellman group. In aggressive mode every transform must use the same group."""
    ciphers = [("1=7,14=256", "4"), ("1=7,14=256", "2"), ("1=7,14=128", "4"), ("1=7,14=128", "2"), ("1=5", "2"), ("1=5", "1")]
    groups = ["2"] if aggressive else ["14", "2"]
    return [f"{cipher},2={hash_},3={auth},4={group}"
            for group in groups for auth in ("1", "3") for cipher, hash_ in ciphers]


class IkescanModule(Module):
    id = "ikescan"
    name = "ike-scan"
    description = "IKE VPN endpoint detection, fingerprinting, and aggressive-mode check."
    binary = "ike-scan"
    apt_package = "ike-scan"
    target_type = "service"
    group = "infra"
    service_names = ("isakmp",)
    service_label = "IKE/VPN"
    protocols = ("udp",)
    accepts_guessed = True
    family = "vpn"
    order = 70
    stdout_file = "ike-scan.out"
    expected_flags = ("-M", "-A", "--sport", "--id", "--trans", "--ikev2")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Check", [
                Choice("main", "IKEv1 main mode (standard detection)"),
                Choice("aggressive", "IKEv1 aggressive mode (is it allowed?)"),
                Choice("ikev2", "IKEv2 (detection)"),
            ], default="main",
               help="Run main mode, then aggressive mode, then IKEv2. Aggressive mode sends the group name "
                    "vpntest; a gateway that allows it exposes a hash of the pre-shared key. IKEv2 checks "
                    "whether the gateway speaks the newer protocol (its transforms are negotiated by ike-scan)."),
            Option("transforms", "Transforms", [
                Choice("default", "ike-scan's own (DES and 3DES, older gateways)"),
                Choice("wide", "Wider: AES, 3DES, SHA-256, SHA-1 and MD5"),
            ], default="wide",
               help="The ciphers and hashes offered. Newer gateways only answer when AES is offered."),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The ike-scan module needs a host:port service target")

        # A random source port: the default, 500, needs root.
        cmd = ["ike-scan", "-M", "--sport=0"]
        if opts["checks"] == "ikev2":
            # IKEv2 negotiates its own transforms; the IKEv1 --trans proposals and aggressive mode don't apply.
            cmd.append("--ikev2")
        else:
            aggressive = opts["checks"] == "aggressive"
            if aggressive:
                cmd += ["-A", "--id=vpntest"]
            if opts["transforms"] == "wide":
                cmd += [f"--trans=({t})" for t in transforms(aggressive)]
        if t.port != 500:
            cmd.append(f"--dport={t.port}")

        cmd.append(t.host)
        return cmd

    def version_command(self) -> list[str]:
        return ["ike-scan", "--version"]

    def help_command(self) -> list[str]:
        return ["ike-scan", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        text = self.read_text(folder, self.stdout_file)
        if not text.strip():
            return ParseResult("empty", "No results: ike-scan printed nothing. Check the raw output.")

        lower = text.lower()

        # A notify (usually NO-PROPOSAL-CHOSEN) is an answer: there's an IKE endpoint, but it refused what was offered.
        totals = re.search(r"\b(\d+) returned handshake; (\d+) returned notify", lower)
        if totals and totals[1] == "0" and totals[2] != "0":
            refused = re.search(r"notify message \d+ \(([^)]+)\)", lower)
            why = f" ({refused[1].upper()})" if refused else ""
            return ParseResult("ok", f"IKE endpoint found, but it refused every transform offered{why}", [FindingData(
                title="IKE VPN endpoint detected", severity="info", target=target,
                detail=f"The endpoint answered, but accepted none of the transforms offered{why}. Try the other "
                       f"Transforms choice.\n{text[:1000]}", raw_file=self.stdout_file)])

        # Check for no response
        if (totals and totals[1] == "0") or "0 hosts responded" in lower:
            return ParseResult("empty", "No IKE response from the target. The service may not be "
                               "an IKE endpoint, may be firewalled, or may not accept the "
                               "proposed transforms.")

        findings: list[FindingData] = []
        parts: list[str] = []

        # Check for a successful handshake
        handshake_match = re.search(r"(\d+)\s+returned handshake", text)
        if handshake_match and int(handshake_match.group(1)) > 0:
            findings.append(FindingData(
                title="IKE VPN endpoint detected",
                severity="info", target=target,
                detail=f"ike-scan received a valid IKE handshake response.\n{text[:1000]}",
                raw_file=self.stdout_file))
            parts.append("IKE endpoint responsive")

        # Aggressive mode detection
        if "aggressive mode" in lower and ("handshake returned" in lower or "sa=" in lower):
            findings.append(FindingData(
                title="IKE aggressive mode supported",
                severity="medium", target=target,
                detail="The VPN endpoint supports IKE aggressive mode. In aggressive mode, "
                       "a hash of the pre-shared key is sent unprotected and can be captured for "
                       "offline cracking. This can compromise the VPN's pre-shared key.\n\n"
                       f"{text[:1500]}",
                raw_file=self.stdout_file))
            parts.append("AGGRESSIVE MODE")

        # Vendor ID / implementation fingerprint
        vid_matches = re.findall(r"VID=([^\s(]+(?:\s*\([^)]+\))?)", text)
        if vid_matches:
            vendors = ", ".join(dict.fromkeys(vid_matches))  # deduplicate, preserve order
            findings.append(FindingData(
                title=f"IKE vendor ID: {vendors[:80]}",
                severity="info", target=target,
                detail=f"Vendor IDs reported by ike-scan: {vendors}",
                raw_file=self.stdout_file))
            parts.append(f"vendor: {vendors[:40]}")

        # Transform info
        sa_matches = re.findall(r"SA=\(([^)]+)\)", text)
        if sa_matches:
            transforms = "; ".join(sa_matches[:3])
            findings.append(FindingData(
                title="IKE accepted transforms",
                severity="info", target=target,
                detail=f"Accepted security association transforms:\n{transforms}",
                raw_file=self.stdout_file))

        # Notify messages (informational)
        notify_matches = re.findall(r"Notify message \d+ \(([^)]+)\)", text)
        if notify_matches:
            for msg in dict.fromkeys(notify_matches):
                if "no-proposal-chosen" in msg.lower():
                    parts.append("no proposal chosen for some transforms")

        if not findings:
            # We got output but couldn't parse meaningful findings
            findings.append(FindingData(
                title="ike-scan output", severity="info", target=target,
                detail=text[:2000],
                raw_file=self.stdout_file))
            return ParseResult("empty", "ike-scan's output has nothing RunBook recognises. Check the raw output.", findings)

        summary = "; ".join(parts) if parts else f"{len(findings)} finding(s)"
        return ParseResult("ok", summary, findings)


module = IkescanModule()
