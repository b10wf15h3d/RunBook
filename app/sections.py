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
    Family("management", "Management", frozenset({"snmp", "ipmi", "asf-rmcp", "smux", "winrm", "wsman",
                                                  "wsmans"}),
           '<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/>', udp=True,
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
SWEEP_ICON = '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>'
OTHER = Family("other", "Other tools", frozenset(), '<circle cx="12" cy="12" r="9"/>')
BY_ID = {f.id: f for f in FAMILIES}


def family_of(module) -> Family:
    return BY_ID.get(getattr(module, "family", ""), OTHER)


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
    def tools_run(self) -> int:
        return sum(1 for p in self.panels if p.get("runs"))

    @property
    def count_text(self) -> str:
        n, h = len(self.services), self.hosts
        return f"{n} service{'' if n == 1 else 's'} on {h} host{'' if h == 1 else 's'}"

    @property
    def badge(self) -> tuple[str, str]:
        """(text, style) of the section's progress badge: done, partly done or not run."""
        total, done = len(self.panels), self.tools_run
        if not total:
            return ("", "") if self.swept else ("No RunBook tool yet", "neutral")
        if done == total:
            return (f"✓ {done} of {total} tool{'' if total == 1 else 's'} run", "ok")
        if done == 0:
            return ("Not run yet", "pending")
        return (f"{done} of {total} tools run", "pending")


def _service_rows(session: Session, engagement: Engagement) -> list[Service]:
    """In-scope services Nmap found that aren't web services (web tools get those as URLs).
    Scope is checked here, as for the target dropdowns: a service's stored in_scope is for web URLs."""
    from app.core import scope_entries
    entries = scope_entries(session, engagement.id)
    rows = session.exec(select(Service).where(Service.engagement_id == engagement.id, Service.url == "")
                        .order_by(Service.host, Service.port))
    kept = []
    for svc in rows:
        try:
            if in_scope(entries, parse_target(service_target(svc.host, svc.port)))[0]:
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


def _finished_runs(session: Session, engagement: Engagement) -> set[tuple[str, str]]:
    """(module, target) for every finished job. A sweep job counts for each service in its command."""
    from app.core import SWEEP_TARGET, sweep_command_members
    runs = set()
    for j in session.exec(select(Job).where(Job.engagement_id == engagement.id, Job.status == "finished")):
        if j.target == SWEEP_TARGET:
            runs.update((j.module, m) for m in sweep_command_members(json.loads(j.command or "[]")))
        else:
            runs.add((j.module, j.target))
    return runs


def _set_status(panel: dict, targets: list[str], finished: set[tuple[str, str]], partial: bool = False) -> None:
    """Adds "runs" (targets with a finished job), "status" (the panel's badge text) and "status_style".
    With partial, a panel run on only some of its targets says so and looks partly done."""
    module = panel["module"]
    panel["runs"] = sum(1 for t in targets if (module.id, t) in finished)
    panel["status_style"] = "ok" if panel["runs"] else "neutral"
    if not targets:
        panel["status"] = ""
    elif not panel["runs"]:
        panel["status"] = "not run"
    elif len(targets) == 1:
        panel["status"] = "✓ run"
    elif partial and panel["runs"] < len(targets):
        panel["status"], panel["status_style"] = f"run on {panel['runs']} of {len(targets)}", "pending"
    else:
        panel["status"] = f"✓ run on {panel['runs']} of {len(targets)}"


def infra_sections(session: Session, engagement: Engagement, panels: list[dict]) -> dict:
    """The Infrastructure group as sections. Adds "runs" (targets with a finished job) and "status"
    (text for the panel's badge) to each panel."""
    from app.core import SWEEP_TARGET
    services = _service_rows(session, engagement)
    finished = _finished_runs(session, engagement)
    sections = {f.id: Section(f) for f in FAMILIES}
    other = Section(OTHER)
    sweep_panels = []

    for panel in panels:
        module = panel["module"]
        targets = [t for t, _ in panel["targets"] if t != SWEEP_TARGET]
        _set_status(panel, targets, finished)
        if getattr(module, "family", "") == "sweep":
            panel["icon"] = SWEEP_ICON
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
        covered = {t for m, t in finished if m in sweep_ids}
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
    with_tools = [s for s in ordered if s.panels and (s.found or s.family.id == "other")]
    return {
        "sweep": sweep_panels,
        "sections": ordered,
        "not_found": not_found,
        "kinds_found": sum(1 for s in sections.values() if s.found),
        "tools_run": sum(s.tools_run for s in with_tools) + sum(1 for p in sweep_panels if p.get("runs")),
        "tools_total": sum(len(s.panels) for s in with_tools) + (len(sweep_panels) if services else 0),
        "anything_found": bool(services),
    }


SEVERITY_RANK = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "unrated", "info"))}


def _sweep_findings(session: Session, engagement: Engagement, module_ids: set[str]) -> list[Finding]:
    """The sweep modules' findings, most severe first, leaving out false positives."""
    rows = session.exec(select(Finding).where(Finding.engagement_id == engagement.id,
                                              col(Finding.module).in_(module_ids)))
    kept = [f for f in rows if f.triage != "false_positive"]
    return sorted(kept, key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.id))


# --- Web engagements: the Web group by kind of test ---------------------------------------------

@dataclass(frozen=True)
class WebFamily:
    id: str
    label: str
    about: str                    # what the section's tools do, shown under its title
    icon: str


WEB_FAMILIES = (
    WebFamily("fingerprint", "Fingerprinting", "WAF and technology",
              '<path d="M12 11v4M8 9a4 4 0 0 1 8 0v4a4 4 0 0 1-1 2.6M6 12V9a6 6 0 0 1 11-3.3M6 16c.5 2 1.5 3.5 3 5'
              'M18 12v1a8 8 0 0 1-1.5 4.7"/>'),
    WebFamily("crawl", "Crawling and content discovery", "Links, files and hidden paths",
              '<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3M8 11h6M11 8v6"/>'),
    WebFamily("headers", "Headers, cookies and TLS", "Security headers, cookies, CORS and TLS configuration",
              '<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/><path d="m9 12 2 2 4-4"/>'),
    WebFamily("vuln", "Vulnerability scanning", "Known issues and misconfigurations",
              '<path d="M8 2v3M16 2v3M7 8h10a1 1 0 0 1 1 1v3a6 6 0 0 1-12 0V9a1 1 0 0 1 1-1zM3 13h3M18 13h3M4 20l3-2'
              'M20 20l-3-2"/>'),
    WebFamily("cms", "CMS", "CMS scanners, offered where WhatWeb or httpx detected their CMS",
              '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M9 9v11"/>'),
)
WEB_OTHER = WebFamily("other", "Other tools", "Tools that don't belong to one kind of test",
                      '<circle cx="12" cy="12" r="9"/>')
WEB_BY_ID = {f.id: f for f in WEB_FAMILIES}
TARGET_PILLS = 6          # target pills shown under a section's title before "+N more"


def web_family_of(module) -> WebFamily:
    if getattr(module, "cms", ()):
        return WEB_BY_ID["cms"]
    return WEB_BY_ID.get(getattr(module, "web_family", ""), WEB_OTHER)


def _short(target: str) -> str:
    """A web target as a pill shows it: without https:// (http:// is kept, so the two stay apart) and
    without a trailing slash."""
    return target.removeprefix("https://").rstrip("/")


@dataclass
class WebSection:
    family: WebFamily
    panels: list[dict] = field(default_factory=list)       # panels with targets
    undetected: list[dict] = field(default_factory=list)   # CMS panels with no detected target yet

    @property
    def targets(self) -> list[str]:
        seen: dict[str, None] = {}
        for p in self.panels:
            for t, _ in p["targets"]:
                seen.setdefault(t, None)
        return list(seen)

    @property
    def target_pills(self) -> list[str]:
        return [_short(t) for t in self.targets[:TARGET_PILLS]]

    @property
    def more_targets(self) -> int:
        return max(0, len(self.targets) - TARGET_PILLS)

    @property
    def tools_run(self) -> int:
        """Tools run on every one of their targets."""
        return sum(1 for p in self.panels if p["targets"] and p["runs"] == len(p["targets"]))

    @property
    def started(self) -> bool:
        return any(p["runs"] for p in self.panels)

    @property
    def about(self) -> str:
        if self.family.id != "cms":
            return self.family.about
        if not self.panels:
            return "Run WhatWeb or httpx first. Each CMS scanner is offered where its CMS is detected."
        # Where is shown by the target pills; this says what was detected and by which tool.
        found: dict[str, None] = {}
        for p in self.panels:
            for note in p.get("cms_notes", {}).values():
                for one in filter(None, note.split("; ")):     # "WordPress (WhatWeb, httpx)"
                    found.setdefault(one, None)
        return "Detected: " + "; ".join(found) if found else self.family.about

    @property
    def badge(self) -> tuple[str, str]:
        total, done = len(self.panels), self.tools_run
        if not total:
            return ("No CMS detected", "neutral") if self.undetected else ("", "")
        if done == total:
            return (f"✓ {done} of {total} tool{'' if total == 1 else 's'} run", "ok")
        if not self.started:
            return ("Not run yet", "pending")
        return (f"{done} of {total} tool{'' if total == 1 else 's'} run", "pending")


def web_sections(session: Session, engagement: Engagement, panels: list[dict]) -> dict:
    """The Web group as sections by kind of test. Adds "runs", "status" and "status_style" to each panel.
    A CMS scanner with no detected target goes in its section's "Not detected" list instead of a panel."""
    finished = _finished_runs(session, engagement)
    sections = {f.id: WebSection(f) for f in WEB_FAMILIES}
    other = WebSection(WEB_OTHER)
    for panel in panels:
        targets = [t for t, _ in panel["targets"]]
        _set_status(panel, targets, finished, partial=True)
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
        "targets": len(targets),
        "runs_done": sum(min(p["runs"], len(p["targets"])) for s in ordered for p in s.panels),
        "runs_total": sum(len(p["targets"]) for s in ordered for p in s.panels),
    }
