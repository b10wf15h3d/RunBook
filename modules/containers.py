"""Container and orchestration APIs: Docker, Kubernetes, etcd and friends.

These are the HTTP(S) control-plane ports an external infrastructure test keeps finding and that no
dedicated module covered before (only the Nuclei network sweep). The module is offered any open
well-known container/orchestration port (service_ports, with accepts_guessed so a port Nmap only named
from the table still qualifies), and any service Nmap identified by name. It runs a safe, read-only
Nmap probe — service/version detection plus http-title and ssl-cert — and reports the exposure, rated
by what sits on that port, with guidance for the manual follow-up (which needs a real API client).

It does not try to authenticate, create containers or read secrets: confirming an exposed control plane
and leaving the exploitation to the tester by hand is the safe default, as elsewhere in RunBook.

Severity by port: a plaintext Docker daemon API (2375) or an etcd client port (2379) is high — reaching
either usually means full control of the host or the cluster's secrets. A TLS Docker API (2376), the
Kubernetes API server (6443) and the kubelet (10250) are unrated: whether they're a finding depends on
whether anonymous access and client-certificate checks are enforced, which the tester confirms.

Not captured from a real run: these services couldn't be stood up where RunBook was developed. The
parser reads Nmap's -sV service fields and the http-title/ssl-cert script output; check the first job's
results against the raw containers.txt.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args

# port: (label, severity, guidance)
PORTS: dict[int, tuple[str, str, str]] = {
    2375: ("Docker Engine API (plaintext HTTP)", "high",
           "An unauthenticated Docker daemon API gives full control of the host: an attacker can start a "
           "privileged container that mounts the host filesystem and escape to root. It should never be "
           "exposed. Confirm with: docker -H tcp://<host>:2375 info"),
    2376: ("Docker Engine API (TLS)", "unrated",
           "The Docker API over TLS should require client-certificate authentication (mutual TLS). Confirm "
           "it rejects connections without a trusted client certificate."),
    2377: ("Docker Swarm management", "info",
           "The Swarm manager port. Confirm it isn't reachable from untrusted networks."),
    2379: ("etcd client API", "high",
           "etcd commonly stores a cluster's configuration and secrets (including Kubernetes secrets). "
           "Confirm it enforces authentication and TLS; an open etcd often exposes those secrets."),
    2380: ("etcd peer API", "unrated",
           "The etcd peer port should only be reachable between cluster members."),
    6443: ("Kubernetes API server", "unrated",
           "Confirm anonymous access is disabled (anonymous-auth=false) and that unauthenticated requests "
           "to the API are rejected. Check the TLS certificate for the cluster it belongs to."),
    10250: ("Kubelet API", "unrated",
            "The kubelet API can allow listing pods and, if anonymous auth is enabled, running commands in "
            "containers. Confirm anonymous access is denied (expect 401/403 on /pods)."),
    10255: ("Kubelet read-only API", "unrated",
            "The read-only kubelet port exposes pod and node metadata without authentication. Confirm it is "
            "disabled or firewalled."),
}
# Nmap service names that map onto the control planes above, when -sV does identify them.
NAME_PORTS = {"docker": 2375, "etcd": 2379, "kubernetes": 6443}


class ContainersModule(Module):
    id = "containers"
    name = "Container APIs"
    description = "Docker, Kubernetes and etcd control-plane exposure (safe, read-only Nmap probe)."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("docker", "etcd", "kubernetes")
    service_label = "container/orchestration"
    service_ports = tuple(PORTS)
    accepts_guessed = True
    family = "containers"
    order = 61
    expected_flags = ("-sT", "-sV", "-Pn", "-p", "--script", "-oX", "-oN")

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
            raise ValueError("The container APIs module needs a host:port service target")
        return ["nmap", "-sT", "-sV", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                "--script", "+http-title,+ssl-cert", "-oX", "containers.xml", "-oN", "containers.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "containers.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"containers.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("containers.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("containers.xml is incomplete (the scan did not finish)")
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

        known = PORTS.get(port_number) or PORTS.get(NAME_PORTS.get(name, -1))
        label, severity, guidance = known or (
            f"Container/orchestration service on {port_number}", "unrated",
            "This is a well-known container or orchestration port. Confirm what it is and whether it "
            "enforces authentication.")

        detail = [guidance, ""]
        if product:
            detail.append(f"Nmap -sV: {product}")
        title_out = outputs.get("http-title")
        if title_out:
            detail.append(f"http-title: {title_out}")
        cert_out = outputs.get("ssl-cert")
        if cert_out:
            detail.append(f"ssl-cert:\n{cert_out}")
        finding = FindingData(f"{label} exposed", severity, target, "\n".join(detail).strip(), "containers.txt")
        return ParseResult("ok", f"{label} exposed", [finding])


module = ContainersModule()
