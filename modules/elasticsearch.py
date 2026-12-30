"""Elasticsearch: confirm an Elasticsearch REST API that answers without authentication, and read its
version.

Elasticsearch speaks HTTP on 9200, which Nmap labels "http" with -sV rather than a distinct service
name, so this module is offered by the well-known port (9200/9300) as well as by name. It runs -sV
together with RunBook's own small script (tools/nse/runbook-http-root.nse), which asks for "/" and prints
the status and body: that is where Elasticsearch returns its banner JSON (cluster name, version, the
"You Know, for Search" tagline). Nmap has no script of its own that prints a response body.

A 200 with the banner is unauthenticated access, and a 401 or 403 means it asks who you are. -sV naming
the product is a weaker signal, used when neither was seen. Listing indices (GET /_cat/indices) is a
one-line manual follow-up this deliberately leaves to the tester.

NOTE: this targets plain-HTTP 9200. An Elasticsearch behind TLS (9243/9200 with https) is picked up by
the web pipeline (httpx, Nuclei) instead.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult
from modules.nmap import ipv6_args

BANNER = "runbook-http-root"
BANNER_SCRIPT = Path(__file__).resolve().parent.parent / "tools" / "nse" / f"{BANNER}.nse"
# Markers in the "/" response that identify an Elasticsearch node answering unauthenticated.
ES_MARKERS = ("cluster_name", "you know, for search", "lucene_version", "cluster_uuid")


class ElasticsearchModule(Module):
    id = "elasticsearch"
    name = "Elasticsearch"
    description = "Confirms an Elasticsearch REST API reachable without authentication, with its version."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("elasticsearch",)
    service_ports = (9200, 9300)
    service_label = "Elasticsearch"
    accepts_guessed = True
    family = "databases"
    order = 60
    expected_flags = ("-sT", "-sV", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("timing", "Timing", [
                Choice("T2", "Polite (-T2)"),
                Choice("T3", "Normal (-T3)"),
            ], default="T2", help="One unauthenticated GET / to read the node banner. Read-only."),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The Elasticsearch module needs a host:port service target")
        return ["nmap", "-sT", "-sV", "-Pn", *ipv6_args(t.host), f"-{opts['timing']}", "-p", str(t.port),
                "--script", f"+{BANNER_SCRIPT}", "-oX", "elasticsearch.xml", "-oN", "elasticsearch.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "elasticsearch.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"elasticsearch.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("elasticsearch.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("elasticsearch.xml is incomplete (the scan did not finish)")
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

        # Version from the structured -sV service element (robust), plus whatever "/" returned.
        service = port.find("service")
        product = (service.get("product") or "") if service is not None else ""
        svc_version = (service.get("version") or "") if service is not None else ""
        is_es_product = "elasticsearch" in (product + " " + (service.get("name", "") if service is not None else "")).lower()
        http_out = next((((s.get("output") or "").strip()) for s in port.findall("script")
                        if s.get("id") == BANNER), "")
        status = re.match(r"status: (\d+)", http_out)
        status = int(status[1]) if status else None
        # Version from the banner JSON if -sV didn't give one.
        if not svc_version:
            m = re.search(r'"number"\s*:\s*"([\w.]+)"', http_out)
            if m:
                svc_version = m[1]
        banner_seen = any(marker in http_out.lower() for marker in ES_MARKERS)

        findings: list[FindingData] = []
        version_text = f" v{svc_version}" if svc_version else ""

        def add(title: str, severity: str, detail: str) -> None:
            findings.append(FindingData(title, severity, target, detail, "elasticsearch.txt"))

        if status in (401, 403):
            add(f"Elasticsearch: authentication required{version_text}" if is_es_product else
                "Port asks for authentication", "info",
                f"GET / was refused with HTTP {status}.\n\n{http_out}")
            return ParseResult("ok", f"auth required (HTTP {status})", findings)
        if banner_seen:
            add(f"Elasticsearch: unauthenticated access{version_text}", "high",
                f"GET / returned the Elasticsearch node banner without authentication.\n\n{http_out}\n\n"
                "The REST API is reachable with no credentials: an attacker can read, modify and delete "
                "every index. List them with GET /_cat/indices?v. Put Elasticsearch behind authentication "
                "(the built-in security features) and off the public internet.")
            return ParseResult("ok", "NO AUTH" + (f" — {product} {svc_version}".rstrip() if product or svc_version else ""),
                               findings)
        if is_es_product:
            add(f"Elasticsearch reachable without authentication{version_text}", "medium",
                f"Nmap identified {product or 'Elasticsearch'} {svc_version} from the unauthenticated response to "
                f"'/'. The banner markers weren't captured in this run, so confirm by hand with GET / and "
                "GET /_cat/indices?v, but a node that answers -sV unauthenticated is normally fully open.")
            return ParseResult("ok", f"likely open — {product} {svc_version}".rstrip(), findings)
        answered = status is not None
        detail = f"GET /:\n{http_out}" if http_out else "GET / got no output: the script may not have run."
        add("Elasticsearch not confirmed on this port", "info",
            "Port open, but neither the node banner nor an Elasticsearch -sV fingerprint was seen. It may "
            f"use TLS or not be Elasticsearch.\n\n{detail}")
        if not answered:
            return ParseResult("partial", "Not confirmed: GET / got no HTTP response. Check the raw output.",
                               findings)
        return ParseResult("ok", "not confirmed", findings)


module = ElasticsearchModule()
