"""Data for the engagement's tabs: the tab bar's counts, the Services tab and the Findings tab."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlencode

from sqlmodel import Session, col, func, select

from app.core import panel_subsets, scope_entries, target_choices
from app.merge import merge_findings, single_issues
from app.models import Engagement, Finding, Job, Service
from app.registry import all_modules
from app.scope import ScopeError, in_scope, parse_target, service_target

SEVERITIES = ("critical", "high", "medium", "low", "unrated", "info")
DEFAULT_SEVERITIES = ("critical", "high", "medium", "low", "unrated")   # info is hidden until asked for
SEVERITY_ORDER = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "unrated", "info"))}


_issue_counts: dict[int, tuple[int, tuple[int, int]]] = {}    # engagement: (what it was counted from, counts)


def issue_counts(session: Session, engagement_id: int, rows: list) -> tuple[int, int]:
    """(issues, issues left to rate), with duplicates merged as on the Findings tab. Every open tab asks every
    two seconds, so findings are only merged again when one is added, removed, triaged or rated (rows)."""
    seen = hash(tuple(tuple(r) for r in rows))
    cached = _issue_counts.get(engagement_id)
    if cached and cached[0] == seen:
        return cached[1]
    issues = merge_findings(list(session.exec(select(Finding).where(Finding.engagement_id == engagement_id)
                                              .order_by(col(Finding.id)))))
    counts = len(issues), sum(1 for i in issues if i.severity == "unrated" and i.triage != "false_positive")
    _issue_counts[engagement_id] = (seen, counts)
    return counts


def tab_counts(session: Session, engagement_id: int) -> dict:
    """Counts for the tab bar, also returned by the status endpoint so the tabs update live."""
    findings = list(session.exec(select(Finding.id, Finding.triage, Finding.rating, Finding.created_at)
                                 .where(Finding.engagement_id == engagement_id)))
    issues, unrated = issue_counts(session, engagement_id, findings)
    services = list(session.exec(select(Service.id).where(Service.engagement_id == engagement_id)))
    return {
        "findings": issues,
        "unrated": unrated,
        "services": len(services),
        "jobs": session.exec(select(func.count(Job.id)).where(Job.engagement_id == engagement_id)).one(),
        "latest_finding": max((f[0] for f in findings), default=0),
        "latest_service": max(services, default=0),
    }


def host_of(target: str) -> str:
    """The host a finding's target is on, for grouping: a URL's host, a service's host, or the target."""
    try:
        return parse_target(target).host
    except ScopeError:
        return target.split(" (", 1)[0]   # Nmap labels targets "name (address)"


# --- Services tab --------------------------------------------------------------------

@dataclass
class ServiceRow:
    service: Service
    in_scope: bool
    production: bool
    actions: list[tuple[str, str]] = field(default_factory=list)   # (tool name, link to the Run tab)


@dataclass
class HostBlock:
    host: str
    rows: list[ServiceRow]
    production: bool
    jobs: list[int]


def service_scope(entries, svc: Service) -> tuple[bool, bool]:
    """(in scope, production) for a discovered service: its URL if it's a web service, else its host."""
    try:
        candidate = parse_target(svc.url) if svc.url else parse_target(svc.host)
    except ScopeError:
        return False, False
    return in_scope(entries, candidate)


def tool_targets(session: Session, engagement: Engagement) -> list[tuple[str, str, set[str]]]:
    """(panel key, tool name, targets it's offered) for every panel the engagement shows."""
    result = []
    for module in all_modules():
        for subset in panel_subsets(engagement, module).values():
            key = module.id + (f":{subset}" if subset else "")
            if module.target_type == "host":
                continue   # host tools take whole hosts, not a single service
            targets = {t for t, _ in target_choices(session, engagement, module)}
            if subset == "web":
                targets = {t for t in targets if "://" in t}
            elif subset == "services":
                targets = {t for t in targets if "://" not in t}
            if targets:
                result.append((key, module.name, targets))
    return result


def services_view(session: Session, engagement: Engagement, args: dict) -> dict:
    entries = scope_entries(session, engagement.id)
    proto = args.get("proto", "all")
    scope_only = args.get("scope", "1") == "1"
    web_only = args.get("web") == "1"
    identified_only = args.get("identified") == "1"
    query = (args.get("q") or "").strip().lower()
    services = list(session.exec(select(Service).where(Service.engagement_id == engagement.id)
                                 .order_by(Service.host, Service.protocol, Service.port)))
    tools = tool_targets(session, engagement)
    counts = {"all": len(services), "tcp": sum(s.protocol == "tcp" for s in services),
              "udp": sum(s.protocol == "udp" for s in services)}
    blocks: dict[str, HostBlock] = {}
    for svc in services:
        scoped, production = service_scope(entries, svc)
        if proto in ("tcp", "udp") and svc.protocol != proto:
            continue
        if scope_only and not scoped:
            continue
        if web_only and not svc.url:
            continue
        if identified_only and svc.method == "table":
            continue
        text = " ".join(str(v) for v in (svc.host, svc.port, svc.protocol, svc.name, svc.product, svc.version,
                                         svc.url, svc.probe_title)).lower()
        if query and query not in text:
            continue
        row = ServiceRow(svc, scoped, production)
        if scoped and svc.protocol == "tcp":
            target = svc.url or service_target(svc.host, svc.port)
            for key, name, targets in tools:
                if target in targets:
                    row.actions.append((name, f"/engagements/{engagement.id}?"
                                              + urlencode({"tool": key, "target": target}) + f"#panel-{key}"))
        block = blocks.setdefault(svc.host, HostBlock(svc.host, [], False, []))
        block.rows.append(row)
        block.production = block.production or production
        if svc.job_id and svc.job_id not in block.jobs:
            block.jobs.append(svc.job_id)
    return {"blocks": list(blocks.values()), "proto_counts": counts, "shown": sum(len(b.rows) for b in blocks.values()),
            "filters": {"proto": proto, "scope": scope_only, "web": web_only, "identified": identified_only,
                        "q": args.get("q", "")}}


# --- Findings tab --------------------------------------------------------------------

def findings_view(session: Session, engagement: Engagement, args: dict) -> dict:
    """The Findings tab. Each row is an issue: one finding, or, with "Merge duplicates" on (the default),
    the same issue reported by several tools or runs on one host and port (see app/merge.py)."""
    findings = list(session.exec(select(Finding).where(Finding.engagement_id == engagement.id)
                                 .order_by(col(Finding.id))))
    raw_sev = args.get("sev")
    selected = [s for s in (raw_sev.split(",") if raw_sev is not None else DEFAULT_SEVERITIES) if s in SEVERITIES]
    triage = args.get("triage", "")
    module = args.get("module", "")
    target_host = args.get("host", "")
    query = (args.get("q") or "").strip().lower()
    group = args.get("group", "1") == "1"
    merge = args.get("merge", "1") == "1"

    issues = merge_findings(findings) if merge else single_issues(findings)
    counts = {s: sum(1 for i in issues if i.severity == s) for s in SEVERITIES}
    shown = [i for i in issues
             if i.severity in selected
             and (not triage or any(f.triage == triage for f in i.findings))
             and (not module or module in i.modules)
             and (not target_host or any(host_of(f.target) == target_host for f in i.findings))
             and (not query or query in i.text.lower())]
    rank = lambda i: SEVERITY_ORDER.get(i.severity, 9)
    shown.sort(key=lambda i: (rank(i), i.findings[0].module, i.findings[0].target, i.findings[0].id))
    by_host: dict[str, list] = {}
    for issue in shown:
        by_host.setdefault(host_of(issue.findings[0].target) if group else "", []).append(issue)
    # The target with the worst issue first, then the one with more issues that bad
    order = sorted(by_host.items(), key=lambda g: (rank(g[1][0]), -sum(rank(i) == rank(g[1][0]) for i in g[1]), g[0]))
    groups = [{"host": host, "issues": items,
               "counts": [(s, n) for s in SEVERITIES if (n := sum(1 for i in items if i.severity == s))]}
              for host, items in order]

    def link(**changes) -> str:
        """This page's address with some filters changed."""
        params = {"sev": ",".join(selected), "triage": triage, "module": module, "host": target_host,
                  "q": args.get("q", ""), "group": "1" if group else "0", "merge": "1" if merge else "0"}
        params.update(changes)
        return f"/engagements/{engagement.id}/findings?" + urlencode({k: v for k, v in params.items() if v != ""})

    chips = []
    for sev in SEVERITIES:
        on = sev in selected
        toggled = [s for s in SEVERITIES if (s in selected) != (s == sev)]
        chips.append({"severity": sev, "count": counts[sev], "on": on, "link": link(sev=",".join(toggled) or "none")})
    hosts = sorted({host_of(f.target) for f in findings})
    modules = sorted({f.module for f in findings})
    merged_away = len(findings) - len(issues)
    return {"groups": groups, "shown": len(shown), "total": len(issues), "findings_total": len(findings),
            "merged_away": merged_away, "merging": merge, "chips": chips, "hosts": hosts,
            "module_ids": modules, "info_hidden": "info" not in selected and counts["info"] > 0,
            "show_info": link(sev=",".join(selected + ["info"])), "grouped": group,
            "filters": {"sev": ",".join(selected), "triage": triage, "module": module, "host": target_host,
                        "q": args.get("q", "")}}


# --- Map tab ---------------------------------------------------------------------------

_PORT_IN_TITLE = re.compile(r"\((\d+)/(tcp|udp)\)")
_OPEN_PORT = re.compile(r"^Open port (\d+)/(tcp|udp)\b")


def finding_port(finding: Finding) -> tuple[str, int | None, str]:
    """(host, port, protocol) a finding is about. port is None for a finding about the host as a whole.
    Targets can be host:port, a URL, or a host; Nmap's script issues name the port in the title."""
    try:
        t = parse_target(finding.target)
    except ScopeError:
        t = None
    if t is not None and t.kind in ("service", "url"):
        return t.host, t.effective_port, "tcp"
    host = t.host if t is not None else host_of(finding.target)
    match = _PORT_IN_TITLE.search(finding.title)
    if match:
        return host, int(match[1]), match[2]
    return host, None, ""


def subnet_of(host: str) -> str:
    """The group a host is drawn in with the "grouped by subnet" layout."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        labels = host.split(".")
        return ".".join(labels[-2:]) if len(labels) > 2 else host   # hostnames by their domain
    return str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False))


def script_names(detail: str) -> list[str]:
    """Script names from an Nmap "Open port" finding's detail (the lines after "Scripts:")."""
    if "\nScripts:\n" not in detail:
        return []
    block = detail.split("\nScripts:\n", 1)[1]
    return [line[:-1] for line in block.splitlines() if line.endswith(":") and not line.startswith(" ")]


def map_view(session: Session, engagement: Engagement) -> dict:
    """Hosts in scope and their open ports, with what the map draws for each. Out-of-scope services (only
    possible if the scope was edited after scanning) are left out."""
    entries = scope_entries(session, engagement.id)
    services = list(session.exec(select(Service).where(Service.engagement_id == engagement.id)
                                 .order_by(Service.host, Service.protocol, Service.port)))
    findings = list(session.exec(select(Finding).where(Finding.engagement_id == engagement.id)))
    tools = tool_targets(session, engagement)
    issues: dict[tuple[str, int | None, str], int] = {}
    scripts: dict[tuple[str, int, str], list[str]] = {}
    for f in findings:
        host, port, proto = finding_port(f)
        opened = _OPEN_PORT.match(f.title) if f.module in ("nmap", "nmap-udp") else None
        if opened:   # Nmap's "Open port 2121/tcp: ftp" findings carry the port's script output
            scripts[(host, int(opened[1]), opened[2])] = script_names(f.detail)
        if f.rated_severity == "info" or f.triage == "false_positive":
            continue
        key = (host, port, proto if port is not None else "")
        issues[key] = issues.get(key, 0) + 1
    hosts: dict[str, dict] = {}
    base = f"/engagements/{engagement.id}"
    for svc in services:
        scoped, production = service_scope(entries, svc)
        if not scoped:
            continue
        actions = []
        if svc.protocol == "tcp":
            target = svc.url or service_target(svc.host, svc.port)
            actions = [[name, f"{base}?" + urlencode({"tool": key, "target": target}) + f"#panel-{key}"]
                       for key, name, targets in tools if target in targets]
        guess = svc.method == "table"
        kind = "guess" if guess else "web" if svc.url else "tool" if actions else "other"
        # Findings on a web service are keyed by its URL's port, always TCP
        count = issues.get((svc.host, svc.port, svc.protocol), 0)
        host = hosts.setdefault(svc.host, {
            "host": svc.host, "subnet": subnet_of(svc.host), "production": False, "ports": [],
            "issues": issues.get((svc.host, None, ""), 0),
            "services_link": f"{base}/services?" + urlencode({"q": svc.host, "scope": "0"}),
            "findings_link": f"{base}/findings?" + urlencode({"host": svc.host}),
        })
        host["production"] = host["production"] or production
        host["ports"].append({
            "id": svc.id, "port": svc.port, "proto": svc.protocol, "name": svc.name or "unknown",
            "product": " ".join(p for p in (svc.product, svc.version) if p), "tls": svc.tls, "url": svc.url,
            "kind": kind, "guess": guess, "issues": count, "actions": actions, "job": svc.job_id,
            "scripts": scripts.get((svc.host, svc.port, svc.protocol), []),
            "http": (f"HTTP {svc.probe_status}" + (f" · {svc.probe_title}" if svc.probe_title else "")
                     if svc.probe_live else "No HTTP response" if svc.probe_live is False else ""),
            "screenshot": svc.probe_screenshot,
            "services_link": f"{base}/services?" + urlencode({"q": svc.host, "scope": "0"}) + f"#svc-{svc.id}",
            "findings_link": f"{base}/findings?" + urlencode({"host": svc.host, "q": f"{svc.port}"}),
        })
    for host in hosts.values():
        host["issues"] += sum(p["issues"] for p in host["ports"])
    return {"hosts": list(hosts.values())}
