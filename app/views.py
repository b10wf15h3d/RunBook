"""Data for the engagement's tabs: the tab bar's counts, the Services tab and the Findings tab."""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import urlencode

from sqlmodel import Session, col, func, select

from app.core import panel_subsets, scope_entries, target_choices
from app.merge import merge_findings, single_issues
from app.models import Engagement, Finding, Job, ScopeEntry, Service
from app.registry import all_modules
from app.scope import ScopeError, engagement_status, in_scope, parse_target, service_target
from app.sections import finished_runs

SEVERITIES = ("critical", "high", "medium", "low", "unrated", "info")
DEFAULT_SEVERITIES = ("critical", "high", "medium", "low", "unrated")   # info is hidden until asked for
SEVERITY_ORDER = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "unrated", "info"))}


_issue_counts: dict[int, tuple[int, tuple[int, dict[str, int]]]] = {}    # engagement: (counted from, counts)


def issue_counts(session: Session, engagement_id: int, rows: list) -> tuple[int, dict[str, int]]:
    """(issues, issues by severity without false positives), with duplicates merged as on the Findings tab.
    Every open tab asks every two seconds, so findings are only merged again when one is added, removed,
    triaged or rated (rows)."""
    seen = hash(tuple(tuple(r) for r in rows))
    cached = _issue_counts.get(engagement_id)
    if cached and cached[0] == seen:
        return cached[1]
    issues = merge_findings(list(session.exec(select(Finding).where(Finding.engagement_id == engagement_id)
                                              .order_by(col(Finding.id)))))
    real = [i.severity for i in issues if i.triage != "false_positive"]
    counts = len(issues), {s: real.count(s) for s in SEVERITIES}
    _issue_counts[engagement_id] = (seen, counts)
    return counts


def tab_counts(session: Session, engagement_id: int) -> dict:
    """Counts for the tab bar, also returned by the status endpoint so the tabs update live."""
    findings = list(session.exec(select(Finding.id, Finding.triage, Finding.rating, Finding.created_at)
                                 .where(Finding.engagement_id == engagement_id)))
    issues, by_severity = issue_counts(session, engagement_id, findings)
    services = list(session.exec(select(Service.id).where(Service.engagement_id == engagement_id,
                                                          col(Service.gone_job).is_(None))))
    return {
        "findings": issues,
        "unrated": by_severity["unrated"],
        "services": len(services),
        "jobs": session.exec(select(func.count(Job.id)).where(Job.engagement_id == engagement_id)).one(),
        "latest_finding": max((f[0] for f in findings), default=0),
        "latest_service": max(services, default=0),
    }


# --- Engagements list ------------------------------------------------------------------

def when(moment: datetime, now: datetime) -> str:
    """"today 14:10", "yesterday 09:30" or "27 Nov 16:42"."""
    days = (now.date() - moment.date()).days
    day = {0: "today", 1: "yesterday"}.get(days) or f"{moment.day} {moment:%b}" + (f" {moment.year}" if days > 300 else "")
    return f"{day} {moment:%H:%M}"


def _dates(e: Engagement) -> str:
    start, end = e.start_date, e.end_date
    year = f" {start.year}" if start.year != end.year else ""
    return f"{start.day} {start:%b}{year} to {end.day} {end:%b} {end.year}"


def engagement_rows(session: Session, engagements: list[Engagement], now: datetime | None = None) -> dict:
    """The engagements list: each one's dates, jobs and findings at a glance, with ended ones apart."""
    now = now or datetime.now()
    today = now.date()
    jobs: dict[int, list] = {}
    for row in session.exec(select(Job.engagement_id, Job.module, Job.status, Job.finished_at).order_by(col(Job.id))):
        jobs.setdefault(row[0], []).append(row)
    findings: dict[int, list] = {}
    for eid, *rest in session.exec(select(Finding.engagement_id, Finding.id, Finding.triage, Finding.rating,
                                          Finding.created_at)):
        findings.setdefault(eid, []).append(tuple(rest))
    targets = dict(session.exec(select(ScopeEntry.engagement_id, func.count(ScopeEntry.id))
                                .group_by(ScopeEntry.engagement_id)).all())
    names = {m.id: m.name for m in all_modules()}
    current, upcoming, ended = [], [], []
    for e in engagements:
        mine = jobs.get(e.id, [])
        running = next((names.get(m, m) for _, m, status, _ in mine if status == "running"), "")
        last = max((j for j in mine if j[3]), key=lambda j: j[3], default=None)
        total, by_severity = issue_counts(session, e.id, findings.get(e.id, []))
        status, _ = engagement_status(e, today)
        if today > e.end_date:
            days = (today - e.end_date).days
            status = f"Ended {'yesterday' if days == 1 else f'{days} days ago'}"
        row = {
            "e": e, "status": status, "live": e.start_date <= today <= e.end_date, "dates": _dates(e),
            "targets": targets.get(e.id, 0), "running": running, "jobs": len(mine),
            "queued": sum(1 for j in mine if j[2] == "queued"),
            "ran": sum(1 for j in mine if j[2] not in ("queued", "running")),
            "last": f"{names.get(last[1], last[1])}, {when(last[3], now)}" if last else "",
            "issues": total, "counts": [(s, by_severity[s]) for s in ("critical", "high", "medium", "low")
                                        if by_severity[s]],
            "to_rate": by_severity["unrated"],
        }
        (ended if today > e.end_date else upcoming if today < e.start_date else current).append(row)
    current.sort(key=lambda r: (r["e"].end_date, r["e"].id))
    upcoming.sort(key=lambda r: (r["e"].start_date, r["e"].id))
    ended.sort(key=lambda r: (r["e"].end_date, r["e"].id), reverse=True)
    return {"current": current + upcoming, "ended": ended}


def host_of(target: str) -> str:
    """The host a finding's target is on, for grouping: a URL's host, a service's host, or the target."""
    try:
        return parse_target(target).host
    except ScopeError:
        return target.split(" (", 1)[0]   # Nmap labels targets "name (address)"


def host_sort_key(host: str):
    """Order hosts naturally: IP addresses numerically (so 10.0.0.2 comes before 10.0.0.10, not
    after it as a string sort gives), then hostnames alphabetically. IPv4 before IPv6 before names.
    The leading tag keeps the tuples type-compatible so IPs and names never compare element-for-element."""
    try:
        ip = ipaddress.ip_address(host)
        return (0, ip.version, int(ip))
    except ValueError:
        return (1, 0, host)


# --- Services tab --------------------------------------------------------------------

@dataclass
class ServiceRow:
    service: Service
    in_scope: bool
    actions: list[tuple[str, str]] = field(default_factory=list)   # (tool name, link to the Run tab): not run yet
    done: list[tuple[str, str]] = field(default_factory=list)      # the same, for tools with full results on it
    unsure: list[tuple[str, str]] = field(default_factory=list)    # the same, where a run tested nothing or part
    outputs: list[tuple[str, str]] = field(default_factory=list)   # (tool name, link to its latest run's stdout.log)


@dataclass
class HostBlock:
    host: str
    rows: list[ServiceRow]
    jobs: list[int]


def service_scope(entries, svc: Service) -> bool:
    """Is a discovered service in scope? Checks its URL if it's a web service, else its host."""
    try:
        candidate = parse_target(svc.url) if svc.url else parse_target(svc.host)
    except ScopeError:
        return False
    return in_scope(entries, candidate)


def tool_targets(session: Session, engagement: Engagement) -> list[tuple[str, str, set[str], tuple[str, ...]]]:
    """(panel key, tool name, targets it's offered, protocols it tests) for every panel the engagement shows."""
    result = []
    for module in all_modules():
        for subset in panel_subsets(engagement, module).values():
            key = module.id + (f":{subset}" if subset else "")
            if module.target_type == "host":
                continue   # host tools take whole hosts, not a single service
            targets = set(target_choices(session, engagement, module))
            if subset == "web":
                targets = {t for t in targets if "://" in t}
            elif subset == "services":
                targets = {t for t in targets if "://" not in t}
            if targets:
                result.append((key, module.name, targets, module.protocols))
    return result


def run_again_link(engagement: Engagement, job: Job) -> str:
    """A link that opens a job's tool on the Run tab with the same target and options, ready to check before
    pressing Run. "" while the job is waiting or running, or if the engagement's type doesn't offer the tool.
    The authentication profile isn't carried over: that's always chosen by hand."""
    module = next((m for m in all_modules() if m.id == job.module), None)
    if module is None or job.status in ("queued", "running"):
        return ""
    web = "://" in job.target
    subset = next((s for s in panel_subsets(engagement, module).values() if not s or (s == "web") == web), None)
    if subset is None:
        return ""
    key = module.id + (f":{subset}" if subset else "")
    options = {f"opt_{name}": value for name, value in json.loads(job.options or "{}").items()}
    return (f"/engagements/{engagement.id}?" + urlencode({"tool": key, "target": job.target, "again": job.id,
                                                         **({"auth": job.auth_name} if job.auth_name else {}), **options})
            + f"#panel-{key}")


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
    finished = finished_runs(session, engagement)
    gone = sum(s.gone_job is not None for s in services)
    show_gone = args.get("gone") == "1"
    if not show_gone:
        services = [s for s in services if s.gone_job is None]
    counts = {"all": len(services), "tcp": sum(s.protocol == "tcp" for s in services),
              "udp": sum(s.protocol == "udp" for s in services)}
    blocks: dict[str, HostBlock] = {}
    for svc in services:
        scoped = service_scope(entries, svc)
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
        row = ServiceRow(svc, scoped)
        if scoped and svc.gone_job is None:
            target = svc.url or service_target(svc.host, svc.port)
            for key, name, targets, protocols in tools:
                if target in targets and svc.protocol in protocols:
                    run = key.split(":")[0], target
                    job_id = finished.done.get(run) or finished.unsure.get(run)
                    (row.done if run in finished.done else row.unsure if job_id else row.actions).append((name, f"/engagements/{engagement.id}?"
                                              + urlencode({"tool": key, "target": target}) + f"#panel-{key}"))
                    if job_id:
                        row.outputs.append((name, f"/jobs/{job_id}/files/stdout.log"))
        block = blocks.setdefault(svc.host, HostBlock(svc.host, [], []))
        block.rows.append(row)
        if svc.job_id and svc.job_id not in block.jobs:
            block.jobs.append(svc.job_id)
    ordered_blocks = sorted(blocks.values(), key=lambda b: host_sort_key(b.host))
    return {"blocks": ordered_blocks, "gone": gone, "proto_counts": counts, "shown": sum(len(b.rows) for b in blocks.values()),
            "filters": {"proto": proto, "scope": scope_only, "web": web_only, "identified": identified_only,
                        "gone": show_gone, "q": args.get("q", "")}}


# --- Findings tab --------------------------------------------------------------------

PER_PAGE = 100       # issues


def findings_view(session: Session, engagement: Engagement, args: dict) -> dict:
    """The Findings tab. Each row is an issue: one finding, or, with "Merge duplicates" on (the default),
    the same issue reported by several tools or runs on one host and port (see app/merge.py)."""
    from app.issues import findings_of     # app.issues needs app.merge, which needs this module
    findings = findings_of(session, engagement.id)
    raw_sev = args.get("sev")
    selected = [s for s in (raw_sev.split(",") if raw_sev is not None else DEFAULT_SEVERITIES) if s in SEVERITIES]
    triage = args.get("triage", "")
    module = args.get("module", "")
    target_host = args.get("host", "")
    query = (args.get("q") or "").strip().lower()
    retest = args.get("retest", "")
    group = args.get("group", "1")
    group = group if group in ("1", "issue") else "0"      # by target, by issue or not at all
    merge = args.get("merge", "1") == "1"

    issues = merge_findings(findings) if merge else single_issues(findings)
    counts = {s: sum(1 for i in issues if i.severity == s) for s in SEVERITIES}
    shown = [i for i in issues
             if i.severity in selected
             and (not triage or any(f.triage == triage for f in i.findings))
             and (not retest or i.retest == ("" if retest == "none" else retest))
             and (not module or module in i.modules)
             and (not target_host or any(host_of(f.target) == target_host for f in i.findings))
             and (not query or query in i.text.lower())]
    rank = lambda i: SEVERITY_ORDER.get(i.severity, 9)
    shown.sort(key=lambda i: (rank(i), i.findings[0].module, i.findings[0].target, i.findings[0].id))
    grouped: dict[str, list] = {}
    names: dict[str, str] = {}
    for issue in shown:
        key, name = issue.group if group == "issue" else (host_of(issue.findings[0].target),) * 2 if group == "1" else ("", "")
        grouped.setdefault(key, []).append(issue)
        names.setdefault(key, name)
    # The group with the worst issue first, then the one with more issues that bad
    order = sorted(grouped.items(), key=lambda g: (rank(g[1][0]), -sum(rank(i) == rank(g[1][0]) for i in g[1]), g[0]))
    # A page of issues at a time. A group can carry on over the page.
    pages = max(1, -(-len(shown) // PER_PAGE))
    number = min(max(1, int(args["page"])), pages) if args.get("page", "").isdigit() else 1
    first, last, at = (number - 1) * PER_PAGE, number * PER_PAGE, 0
    groups = []
    for n, (key, items) in enumerate(order):
        here = items[max(0, first - at):max(0, last - at)]
        at += len(items)
        if here:
            groups.append({"id": f"g{n}", "name": names[key], "issues": here, "total": len(items),
                           "counts": [(s, c) for s in SEVERITIES if (c := sum(1 for i in items if i.severity == s))]})

    def link(**changes) -> str:
        """This page's address with some filters changed."""
        params = {"sev": ",".join(selected), "triage": triage, "retest": retest, "module": module,
                  "host": target_host, "q": args.get("q", ""), "group": group, "merge": "1" if merge else "0"}
        params.update(changes)
        return f"/engagements/{engagement.id}/findings?" + urlencode({k: v for k, v in params.items() if v != ""})

    chips = []
    for sev in SEVERITIES:
        on = sev in selected
        toggled = [s for s in SEVERITIES if (s in selected) != (s == sev)]
        chips.append({"severity": sev, "count": counts[sev], "on": on, "link": link(sev=",".join(toggled) or "none")})
    hosts = sorted({host_of(f.target) for f in findings}, key=host_sort_key)
    modules = sorted({f.module for f in findings})
    merged_away = len(findings) - len(issues)
    return {"groups": groups, "shown": len(shown), "total": len(issues), "findings_total": len(findings),
            "merged_away": merged_away, "merging": merge, "chips": chips, "hosts": hosts,
            "module_ids": modules, "info_hidden": "info" not in selected and counts["info"] > 0,
            "show_info": link(sev=",".join(selected + ["info"])), "grouped": group,
            "page": number, "pages": pages, "page_link": lambda n: link(page=str(n)),
            "matching_ids": [n for i in shown for n in i.ids],     # every match, on every page
            "first": first + 1 if shown else 0, "last": min(last, len(shown)),
            "filters": {"sev": ",".join(selected), "triage": triage, "retest": retest, "module": module, "host": target_host,
                        "q": args.get("q", "")}}


# --- Screenshots tab -------------------------------------------------------------------

def screenshots_view(session: Session, engagement: Engagement) -> dict:
    """The latest httpx screenshot of each web service, newest kept when a URL was shot more than once."""
    from modules.httpx import HttpxModule
    jobs = list(session.exec(select(Job).where(Job.engagement_id == engagement.id, Job.module == "httpx")))
    shots: list[dict] = []
    status_codes: set[int] = set()
    for job in jobs:
        if not job.folder or not Path(job.folder).is_dir():
            continue
        folder = Path(job.folder)
        jsonl = folder / "httpx.jsonl"
        if not jsonl.exists():
            continue
        for line in jsonl.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(item, dict) or item.get("failed"):
                continue
            shot_path = HttpxModule.screenshot_file(folder, item)
            if not shot_path:
                continue
            status = item.get("status_code")
            if status:
                status_codes.add(int(status))
            shots.append({
                "job_id": job.id, "path": shot_path,
                "url": item.get("url") or item.get("input", ""), "status": status,
                "title": str(item.get("title") or ""),
                "tech": ", ".join(str(t) for t in (item.get("tech") or [])),
                "server": str(item.get("webserver") or ""),
            })
    # Newest screenshot per URL: sort by URL then most-recent job, then drop repeats.
    shots.sort(key=lambda s: (s["url"], -s["job_id"]))
    seen: set[str] = set()
    deduped = [s for s in shots if not (s["url"] in seen or seen.add(s["url"]))]
    return {"screenshots": deduped, "status_codes": sorted(status_codes)}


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
    services = list(session.exec(select(Service).where(Service.engagement_id == engagement.id,
                                                       col(Service.gone_job).is_(None))
                                 .order_by(Service.host, Service.protocol, Service.port)))
    findings = list(session.exec(select(Finding).where(Finding.engagement_id == engagement.id)))
    tools = tool_targets(session, engagement)
    known = {(s.host, s.port, s.protocol) for s in services}
    udp_only = {m.id: m.protocols == ("udp",) for m in all_modules()}
    issues: dict[tuple[str, int | None, str], int] = {}
    scripts: dict[tuple[str, int, str], list[str]] = {}
    for f in findings:
        host, port, proto = finding_port(f)
        if proto == "tcp" and (udp_only.get(f.module) or (host, port, "tcp") not in known) and (host, port, "udp") in known:
            proto = "udp"      # a UDP tool's finding: its target, host:port, doesn't say which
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
        scoped = service_scope(entries, svc)
        if not scoped:
            continue
        target = svc.url or service_target(svc.host, svc.port)
        actions = [[name, f"{base}?" + urlencode({"tool": key, "target": target}) + f"#panel-{key}"]
                   for key, name, targets, protocols in tools if target in targets and svc.protocol in protocols]
        guess = svc.method == "table"
        kind = "guess" if guess else "web" if svc.url else "tool" if actions else "other"
        # Findings on a web service are keyed by its URL's port, always TCP
        count = issues.get((svc.host, svc.port, svc.protocol), 0)
        host = hosts.setdefault(svc.host, {
            "host": svc.host, "subnet": subnet_of(svc.host), "ports": [],
            "issues": issues.get((svc.host, None, ""), 0),
            "services_link": f"{base}/services?" + urlencode({"q": svc.host, "scope": "0"}),
            "findings_link": f"{base}/findings?" + urlencode({"host": svc.host}),
        })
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
    return {"hosts": sorted(hosts.values(), key=lambda h: host_sort_key(h["host"]))}
