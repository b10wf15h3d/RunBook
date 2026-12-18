"""Data for the engagement's tabs: the tab bar's counts, the Services tab and the Findings tab."""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlencode

from sqlmodel import Session, col, select

from app.core import panel_subsets, scope_entries, target_choices
from app.models import Engagement, Finding, Service
from app.registry import all_modules
from app.scope import ScopeError, in_scope, parse_target, service_target

SEVERITIES = ("unrated", "critical", "high", "medium", "low", "info")
DEFAULT_SEVERITIES = ("unrated", "critical", "high", "medium", "low")   # info is hidden until asked for
SEVERITY_ORDER = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "unrated", "info"))}


def tab_counts(session: Session, engagement_id: int) -> dict:
    """Counts for the tab bar, also returned by the status endpoint so the tabs update live."""
    findings = list(session.exec(select(Finding.id, Finding.severity, Finding.triage)
                                 .where(Finding.engagement_id == engagement_id)))
    services = list(session.exec(select(Service.id).where(Service.engagement_id == engagement_id)))
    return {
        "findings": len(findings),
        "unrated": sum(1 for _, sev, triage in findings if sev == "unrated" and triage != "false_positive"),
        "services": len(services),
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
    findings = list(session.exec(select(Finding).where(Finding.engagement_id == engagement.id)
                                 .order_by(col(Finding.id))))
    raw_sev = args.get("sev")
    selected = [s for s in (raw_sev.split(",") if raw_sev is not None else DEFAULT_SEVERITIES) if s in SEVERITIES]
    triage = args.get("triage", "")
    module = args.get("module", "")
    target_host = args.get("host", "")
    query = (args.get("q") or "").strip().lower()
    group = args.get("group", "1") == "1"

    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    shown = [f for f in findings
             if f.severity in selected
             and (not triage or f.triage == triage)
             and (not module or f.module == module)
             and (not target_host or host_of(f.target) == target_host)
             and (not query or query in f"{f.title}\n{f.detail}\n{f.target}\n{f.notes}".lower())]
    shown.sort(key=lambda f: (host_of(f.target) if group else "", SEVERITY_ORDER.get(f.severity, 9), f.module,
                              f.target, f.id))
    groups: list[tuple[str, list[Finding]]] = []
    for f in shown:
        key = host_of(f.target) if group else ""
        if not groups or groups[-1][0] != key:
            groups.append((key, []))
        groups[-1][1].append(f)

    def link(**changes) -> str:
        """This page's address with some filters changed."""
        params = {"sev": ",".join(selected), "triage": triage, "module": module, "host": target_host,
                  "q": args.get("q", ""), "group": "1" if group else "0"}
        params.update(changes)
        return f"/engagements/{engagement.id}/findings?" + urlencode({k: v for k, v in params.items() if v != ""})

    chips = []
    for sev in SEVERITIES:
        on = sev in selected
        toggled = [s for s in SEVERITIES if (s in selected) != (s == sev)]
        chips.append({"severity": sev, "count": counts[sev], "on": on, "link": link(sev=",".join(toggled) or "none")})
    hosts = sorted({host_of(f.target) for f in findings})
    modules = sorted({f.module for f in findings})
    return {"groups": groups, "shown": len(shown), "total": len(findings), "chips": chips, "hosts": hosts,
            "module_ids": modules, "info_hidden": "info" not in selected and counts["info"] > 0,
            "show_info": link(sev=",".join(selected + ["info"])), "grouped": group,
            "filters": {"sev": ",".join(selected), "triage": triage, "module": module, "host": target_host,
                        "q": args.get("q", "")}}
