"""The Infrastructure group of the Run tab on infrastructure engagements, split into sections by the
kind of service each tool tests (remote access, mail, TLS, databases, ...).

Each section says what Nmap found for it (services, hosts, ports) and how much of it has been
tested; tools go in the section named by their Module.family. Sections are ordered with the ones
where Nmap found something first. Nothing here changes what a tool is offered: a panel's targets
still come from core.target_choices.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import json

from sqlmodel import Session, col, select

from app.merge import location
from app.models import Engagement, Finding, Job, Service
from app.scope import ScopeError, in_scope, parse_target, service_target


@dataclass(frozen=True)
class Family:
    id: str
    label: str
    services: frozenset[str]      # Nmap service names (lower case) that belong here
    icon: str                     # SVG path data, drawn as a 24x24 stroke icon
    udp: bool = False             # mostly found by a UDP scan
    exposed: bool = False         # worth flagging when reachable at all ("Open to the internet")


FAMILIES = (
    Family("remote", "Remote access", frozenset({"ssh", "ms-wbt-server", "rdp", "vnc", "telnet", "x11", "rlogin",
                                                 "rsh", "rexec"}),
           '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>'),
    Family("mail", "Mail", frozenset({"smtp", "smtps", "submission", "pop3", "pop3s", "imap", "imaps", "lmtp"}),
           '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>'),
    # TLS services are found by testssl.sh's own rule (Module.accepts_service), not by a fixed list.
    Family("tls", "TLS services", frozenset(),
           '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>'),
    Family("databases", "Databases", frozenset({"mysql", "ms-sql-s", "ms-sql-m", "postgresql", "oracle-tns",
                                                "mongodb", "mongod", "redis", "couchdb", "cassandra",
                                                "elasticsearch", "memcache", "memcached"}),
           '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 '
           '8 3s8-1.3 8-3"/>', exposed=True),
    Family("containers", "Containers & orchestration", frozenset({"docker", "etcd", "kubernetes"}),
           '<rect x="3" y="10" width="7" height="7" rx="1"/><rect x="10" y="10" width="7" height="7" rx="1"/>'
           '<rect x="6.5" y="3.5" width="7" height="6.5" rx="1"/><path d="M14 17h5a2 2 0 0 0 2-3"/>', exposed=True),
    Family("management", "Management", frozenset({"snmp", "ipmi", "asf-rmcp", "smux", "winrm", "wsman",
                                                  "wsmans"}),
           '<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/>', udp=True,
           exposed=True),
    Family("voip", "VoIP", frozenset({"sip", "sips", "h323q931", "iax", "mgcp"}),
           '<path d="M6 3h3l2 5-2.5 1.5a11 11 0 0 0 5 5L16 13l5 2v3a2 2 0 0 1-2 2A17 17 0 0 1 4 5a2 2 0 0 1 2-2z"/>',
           udp=True),
    Family("printers", "Printers", frozenset({"jetdirect", "printer", "ipp", "lpd"}),
           '<path d="M6 9V3h12v6"/><rect x="2" y="9" width="20" height="8" rx="2"/><path d="M6 14h12v7H6z"/>',
           exposed=True),
    Family("names", "Name and time", frozenset({"domain", "ntp", "mdns", "netbios-ns"}),
           '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>', udp=True),
    Family("vpn", "VPN", frozenset({"isakmp", "ipsec-nat-t", "openvpn", "pptp", "l2tp"}),
           '<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/>', udp=True),
    Family("files", "File sharing", frozenset({"ftp", "ftps", "microsoft-ds", "netbios-ssn", "nfs", "rpcbind",
                                              "smb", "afp", "tftp", "rsync"}),
           '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>'),
    Family("directory", "Directory", frozenset({"ldap", "ldapssl", "kerberos-sec", "kpasswd5", "globalcatldap",
                                               "globalcatldapssl"}),
           '<circle cx="12" cy="8" r="4"/><path d="M4 21c1-4 4.5-6 8-6s7 2 8 6"/>'),
)
OTHER = Family("other", "Other tools", frozenset(), '<circle cx="12" cy="12" r="9"/>')
BY_ID = {f.id: f for f in FAMILIES}


def family_of(module) -> Family:
    return BY_ID.get(getattr(module, "family", ""), OTHER)


def applicable(panels: list[dict]) -> list[dict]:
    """The panels with something to test. The others are listed as "Not applicable" and don't count
    towards progress, which could otherwise never be complete."""
    return [p for p in panels if p["targets"]]


def progress(panels: list[dict], every_target: bool = False) -> tuple[int, int]:
    """(tools run, applicable tools). With every_target, a tool counts once it has run on all its targets."""
    usable = applicable(panels)
    return sum(1 for p in usable if (p["runs"] == len(p["available"] or p["targets"]) if every_target else p["runs"])), len(usable)


def progress_badge(done: int, total: int, started: bool) -> tuple[str, str]:
    """(text, style) of a section's progress badge: done, partly done or not run."""
    tools = f"tool{'' if total == 1 else 's'}"
    if not total:
        return "Nothing to test yet", "neutral"
    if done == total:
        return f"✓ {done} of {total} {tools} run", "ok"
    return (f"{done} of {total} {tools} run" if started else "Not run yet"), "pending"


@dataclass
class Section:
    family: Family
    panels: list[dict] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)
    swept: bool = False                                          # a sweep (Nuclei network) covered its services
    sweep_findings: list = field(default_factory=list)          # what the sweep found on them, most severe first
    sweep_findings_total: int = 0

    @property
    def found(self) -> bool:
        return bool(self.services)

    @property
    def hosts(self) -> int:
        return len({s.host for s in self.services})

    @property
    def ports(self) -> list[str]:
        """"22/tcp ssh ×2"-style labels, one per port, protocol and service name."""
        counts: dict[tuple, int] = {}
        for s in self.services:
            key = (s.port, s.protocol, s.name or "?")
            counts[key] = counts.get(key, 0) + 1
        return [f"{port}/{proto} {name}" + (f" ×{n}" if n > 1 else "")
                for (port, proto, name), n in sorted(counts.items())]

    @property
    def progress(self) -> tuple[int, int]:
        return progress(self.panels)

    @property
    def count_text(self) -> str:
        n, h = len(self.services), self.hosts
        return f"{n} service{'' if n == 1 else 's'} on {h} host{'' if h == 1 else 's'}"

    @property
    def badge(self) -> tuple[str, str]:
        """(text, style) of the section's progress badge."""
        if not self.panels:
            return ("", "") if self.swept else ("No RunBook tool yet", "neutral")
        done, total = self.progress
        return progress_badge(done, total, any(p["runs"] or p["unsure"] for p in self.panels))


def _service_rows(session: Session, engagement: Engagement) -> list[Service]:
    """In-scope services Nmap found that aren't web services (web tools get those as URLs).
    Scope is checked here, as for the target dropdowns: a service's stored in_scope is for web URLs."""
    from app.core import scope_entries
    entries = scope_entries(session, engagement.id)
    rows = session.exec(select(Service).where(Service.engagement_id == engagement.id, Service.url == "",
                                              col(Service.gone_job).is_(None))
                        .order_by(Service.host, Service.port))
    kept = []
    for svc in rows:
        try:
            if in_scope(entries, parse_target(service_target(svc.host, svc.port))):
                kept.append(svc)
        except ScopeError:
            continue
    return kept


def infra_services_found(session: Session, engagement: Engagement, in_scope_only: bool = True) -> bool:
    """Whether Nmap has found any non-web service (in scope, unless in_scope_only is False)."""
    if in_scope_only:
        return bool(_service_rows(session, engagement))
    return session.exec(select(Service.id).where(Service.engagement_id == engagement.id, Service.url == "")
                        .limit(1)).first() is not None


def job_result(job: Job) -> tuple[str, str]:
    """(label, status-… style) for a job. A tool can finish without having tested anything, or only part of it,
    so only a job whose results were read in full looks finished."""
    if job.status == "finished" and (job.parse_status != "ok" or job.session_failed_at):
        return "check result", "check"
    return job.status, job.status


def needs_check(jobs: list[Job]) -> list[Job]:
    """The "check result" jobs still to be dealt with, newest first. One is dealt with once a later run of the
    same check (tool, target, options and login) has given a full result; a later run that still needs
    checking takes its place in the list. A sweep only counts for the services it covered."""
    from app.core import SWEEP_TARGET, sweep_command_members

    def members(job: Job) -> set[str]:
        return set(sweep_command_members(json.loads(job.command or "[]"))) if job.target == SWEEP_TARGET else set()

    open_: dict[tuple[str, str, str, str], list[Job]] = {}
    for job in sorted(jobs, key=lambda j: j.id):
        kind = job_result(job)[1]
        if kind not in ("check", "finished"):
            continue
        covered = members(job)
        left = [old for old in open_.get(run_key(job), []) if not members(old) <= covered]
        open_[run_key(job)] = left + [job] if kind == "check" else left
    return sorted((j for group in open_.values() for j in group), key=lambda j: j.id, reverse=True)


def run_key(job: Job) -> tuple[str, str, str, str]:
    """What makes two jobs the same check."""
    return job.module, job.target, job.options, job.auth_name


@dataclass
class Runs:
    """Which tools have finished on which targets: {(module, target): job}."""
    done: dict[tuple[str, str], int] = field(default_factory=dict)      # results read in full
    unsure: dict[tuple[str, str], int] = field(default_factory=dict)    # only runs that tested nothing or part


def finished_runs(session: Session, engagement: Engagement) -> Runs:
    """The latest finished job of each tool on each target. A sweep job counts for each service in its command."""
    from app.core import SWEEP_TARGET, sweep_command_members
    runs = Runs()
    for j in session.exec(select(Job).where(Job.engagement_id == engagement.id, Job.status == "finished")
                          .order_by(col(Job.id))):
        targets = sweep_command_members(json.loads(j.command or "[]")) if j.target == SWEEP_TARGET else [j.target]
        into = runs.done if job_result(j)[1] == "finished" else runs.unsure
        into.update({(j.module, t): j.id for t in targets})
    runs.unsure = {k: job for k, job in runs.unsure.items() if k not in runs.done}
    return runs


def _set_status(panel: dict, targets: list[str], runs: Runs, partial: bool = False) -> None:
    """Adds "done" ({target: its latest job with full results}), "unsure" (the same for targets whose only runs
    tested nothing or part), "last_job" (the latest of those), "runs" (how many targets are done), "status" (the
    panel's badge text) and "status_style".
    With partial, a panel run on only some of its targets says so and looks partly done."""
    module = panel["module"]
    panel["done"] = {t: runs.done[(module.id, t)] for t in targets if (module.id, t) in runs.done}
    panel["unsure"] = {t: runs.unsure[(module.id, t)] for t in targets if (module.id, t) in runs.unsure}
    unsure = len(panel["unsure"])
    panel["last_job"] = max((panel["unsure"] or panel["done"]).values(), default=None)
    panel["runs"] = len(panel["done"])
    panel["status_style"] = "pending" if unsure else "ok" if panel["runs"] else "neutral"
    if not targets:
        panel["status"] = ""
    elif not panel["runs"]:
        panel["status"] = ("not run" if not unsure else "! check result" if len(targets) == 1 else
                           f"! check {unsure} of {len(targets)}")
    elif len(targets) == 1:
        panel["status"] = "✓ run"
    elif partial and panel["runs"] < len(targets):
        panel["status"], panel["status_style"] = f"run on {panel['runs']} of {len(targets)}", "pending"
    else:
        panel["status"] = f"{'' if unsure else '✓ '}run on {panel['runs']} of {len(targets)}"
    if panel["runs"] and unsure:
        panel["status"] += f", check {unsure}"


def infra_sections(session: Session, engagement: Engagement, panels: list[dict]) -> dict:
    """The Infrastructure group as sections. Adds "runs" (targets with a finished job) and "status"
    (text for the panel's badge) to each panel."""
    from app.core import SWEEP_TARGET
    services = _service_rows(session, engagement)
    finished = finished_runs(session, engagement)
    sections = {f.id: Section(f) for f in FAMILIES}
    other = Section(OTHER)
    sweep_panels = []

    for panel in panels:
        module = panel["module"]
        targets = [t for t in panel["targets"] if t != SWEEP_TARGET]
        _set_status(panel, targets, finished)
        if getattr(module, "family", "") == "sweep":
            sweep_panels.append(panel)
        else:
            sections.get(family_of(module).id, other).panels.append(panel)

    tls_modules = [p["module"] for p in panels if family_of(p["module"]).id == "tls"]
    for svc in services:
        name = (svc.name or "").lower()
        for family in FAMILIES:
            if name in family.services:
                sections[family.id].services.append(svc)
        if svc.protocol == "tcp" and svc.method == "probed" and any(m.accepts_service(name, svc.tls) for m in tls_modules):
            sections["tls"].services.append(svc)

    # What the sweep covered and found, per section
    sweep_ids = {p["module"].id for p in sweep_panels}
    if sweep_ids:
        covered = {t for m, t in finished.done if m in sweep_ids}
        found = _sweep_findings(session, engagement, sweep_ids)
        for sec in sections.values():
            places = {(s.host.lower(), s.port) for s in sec.services}
            sec.swept = any(service_target(s.host, s.port) in covered for s in sec.services)
            hits = [f for f in found if location(f) in places]
            sec.sweep_findings, sec.sweep_findings_total = hits[:5], len(hits)

    ordered = [s for s in sections.values() if s.found] + [s for s in sections.values() if not s.found and s.panels]
    if other.panels:
        ordered.append(other)
    not_found = [s for s in sections.values() if not s.found]
    counted = [s.progress for s in ordered if s.found or s.family.id == "other"] + [progress(sweep_panels)]
    return {
        "sweep": sweep_panels,
        "sweep_badge": progress_badge(*progress(sweep_panels), started=False),
        "sections": ordered,
        "not_found": not_found,
        "kinds_found": sum(1 for s in sections.values() if s.found),
        "tools_run": sum(done for done, _ in counted),
        "tools_total": sum(total for _, total in counted),
        "anything_found": bool(services),
    }


SEVERITY_RANK = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "unrated", "info"))}


def _sweep_findings(session: Session, engagement: Engagement, module_ids: set[str]) -> list[Finding]:
    """The sweep modules' findings, most severe first, leaving out false positives."""
    rows = session.exec(select(Finding).where(Finding.engagement_id == engagement.id,
                                              col(Finding.module).in_(module_ids)))
    kept = [f for f in rows if f.triage != "false_positive"]
    return sorted(kept, key=lambda f: (SEVERITY_RANK.get(f.rated_severity, 9), f.id))


# --- The Web group in stages, a suggested order ---------------------------------------------

@dataclass(frozen=True)
class WebFamily:
    id: str
    label: str
    about: str                    # what the section's tools do, shown under its title
    icon: str


WEB_FAMILIES = (
    WebFamily("fingerprint", "Identify", "What is it, and is there a WAF?",
              '<path d="M12 11v4M8 9a4 4 0 0 1 8 0v4a4 4 0 0 1-1 2.6M6 12V9a6 6 0 0 1 11-3.3M6 16c.5 2 1.5 3.5 3 5'
              'M18 12v1a8 8 0 0 1-1.5 4.7"/>'),
    WebFamily("crawl", "Content", "Pages, parameters, files and hidden paths",
              '<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3M8 11h6M11 8v6"/>'),
    WebFamily("headers", "Configuration", "Headers, cookies, CORS and TLS",
              '<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/><path d="m9 12 2 2 4-4"/>'),
    WebFamily("vuln", "Vulnerabilities", "Known issues and misconfigurations",
              '<path d="M8 2v3M16 2v3M7 8h10a1 1 0 0 1 1 1v3a6 6 0 0 1-12 0V9a1 1 0 0 1 1-1zM3 13h3M18 13h3M4 20l3-2'
              'M20 20l-3-2"/>'),
    WebFamily("cms", "CMS", "CMS scanners, offered where WhatWeb or httpx detected their CMS",
              '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M9 9v11"/>'),
)
WEB_OTHER = WebFamily("other", "Other tools", "Tools that don't belong to one kind of test",
                      '<circle cx="12" cy="12" r="9"/>')
WEB_BY_ID = {f.id: f for f in WEB_FAMILIES}


def web_family_of(module) -> WebFamily:
    if getattr(module, "cms", ()):
        return WEB_BY_ID["cms"]
    return WEB_BY_ID.get(getattr(module, "web_family", ""), WEB_OTHER)


@dataclass
class WebSection:
    family: WebFamily
    panels: list[dict] = field(default_factory=list)       # panels with targets
    undetected: list[dict] = field(default_factory=list)   # CMS panels with no detected target yet

    @property
    def targets(self) -> list[str]:
        seen: dict[str, None] = {}
        for p in self.panels:
            for t in p["available"]:
                seen.setdefault(t, None)
        return list(seen)

    @property
    def progress(self) -> tuple[int, int]:
        """Tools run on every one of their targets, and applicable tools."""
        return progress(self.panels, every_target=True)

    @property
    def started(self) -> bool:
        return any(p["runs"] or p["unsure"] for p in self.panels)

    @property
    def about(self) -> str:
        if self.family.id != "cms":
            return self.family.about
        if not self.panels:
            return "Run WhatWeb or httpx first. Each CMS scanner is offered where its CMS is detected."
        # What was detected and by which tool. Where is shown in each tool's target menu.
        found: dict[str, None] = {}
        for p in self.panels:
            for note in p.get("cms_notes", {}).values():
                for one in filter(None, note.split("; ")):     # "WordPress (WhatWeb, httpx)"
                    found.setdefault(one, None)
        return "Detected: " + "; ".join(found) if found else self.family.about

    @property
    def badge(self) -> tuple[str, str]:
        if not self.panels:
            return ("No CMS detected", "neutral") if self.undetected else ("", "")
        done, total = self.progress
        return progress_badge(done, total, self.started)


def web_sections(session: Session, engagement: Engagement, panels: list[dict]) -> dict:
    """The Web group in stages. Adds "runs", "status" and "status_style" to each panel. Progress counts the targets
    "Run on all" covers, not the ones it leaves out (app/sites.py).
    A CMS scanner with no detected target goes in its section's "Not detected" list instead of a panel."""
    finished = finished_runs(session, engagement)
    sections = {f.id: WebSection(f) for f in WEB_FAMILIES}
    other = WebSection(WEB_OTHER)
    for panel in panels:
        targets = list(panel["targets"])
        _set_status(panel, panel["available"] or targets, finished, partial=True)
        sec = sections.get(web_family_of(panel["module"]).id, other)
        if sec.family.id == "cms" and not targets:
            from app.core import CMS_LABELS
            names = [CMS_LABELS.get(c, c) for c in panel["module"].cms]
            listed = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " or " + names[-1]
            panel["undetected_text"] = f"no {listed} detected by WhatWeb or httpx yet"
            sec.undetected.append(panel)
        else:
            sec.panels.append(panel)
    ordered = [s for s in sections.values() if s.panels or s.undetected]
    if other.panels:
        ordered.append(other)
    targets = {t for s in ordered if s.family.id != "cms" for t in s.targets}
    return {
        "sections": ordered,
        "left_out": len({t for s in ordered for p in s.panels for t in p["left_out"]}),
        "targets": len(targets),
        "runs_done": sum(min(p["runs"], len(p["available"])) for s in ordered for p in s.panels),
        "runs_total": sum(len(p["available"]) for s in ordered for p in s.panels),
    }


# --- Groups shown as a single section, and the sidebar ---------------------------------------------

def plain_section(session: Session, engagement: Engagement, panels: list[dict]) -> dict:
    """A group that isn't split up (Discovery): its progress."""
    finished = finished_runs(session, engagement)
    for panel in panels:
        _set_status(panel, list(panel["targets"]), finished)
    done, total = progress(panels)
    return {"progress": (done, total), "badge": progress_badge(done, total, any(p["runs"] or p["unsure"] for p in panels))}


def _nav_item(section_id: str, label: str, counts: tuple[int, int], missing: bool = False) -> dict:
    done, total = counts
    return {"id": section_id, "label": label, "missing": missing, "text": f"{done}/{total}" if total else "–",
            "style": "neutral" if not total else "ok" if done == total else "pending"}


def sidebar(groups: list[dict]) -> list[dict]:
    """The Run tab's shortcuts: one per section, in page order, under each group's name."""
    nav = []
    for g in groups:
        if g.get("sections"):
            sx = g["sections"]
            items = [_nav_item("all-services", "All services", progress(sx["sweep"]))] if sx["sweep"] else []
            items += [_nav_item(s.family.id, s.family.label, s.progress, not s.found and s.family.id != "other")
                      for s in sx["sections"]]
        elif g.get("web_sections"):
            items = [_nav_item("web-" + s.family.id, f"{n} {s.family.label}", s.progress)
                     for n, s in enumerate(g["web_sections"]["sections"], 1)]
        else:
            items = [_nav_item("group-" + g["id"], g["label"], g["plain"]["progress"])]
        nav.append({"label": g["label"] if len(items) > 1 else "", "entries": items})
    return nav
