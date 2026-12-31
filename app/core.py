"""Engagement logic shared by the routes and the job runner."""
from __future__ import annotations

import ipaddress
import json
import re
import shlex
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from sqlmodel import Session, col, select

from app.config import settings
from app.db import log_activity
from app.models import AuthProfile, Engagement, Job, ScopeEntry, Service
from app.auth import choice_label as auth_choice_label, exclude_list, placeholder_headers
from app.auth import profiles_for as auth_profiles_for, unusable as auth_unusable
from app.scope import ScopeError, ScopeResult, Target, check_target, in_scope, normalise, parse_target, service_target
from modules.base import Context, Module


# Engagement types, and the groups of module panels each one offers, in the order they're shown.
ENGAGEMENT_TYPES = {"web": "Web application", "infra": "External infrastructure"}
GROUP_LABELS = {"discovery": "Discovery", "web": "Web", "infra": "Infrastructure"}
GROUPS_FOR_TYPE = {"web": ("discovery", "web"), "infra": ("discovery", "infra", "web")}


def engagement_type(engagement: Engagement) -> str:
    return engagement.kind if engagement.kind in ENGAGEMENT_TYPES else "web"


def _request_cache(session: Session) -> dict:
    """A cache tied to one database Session, so results that depend only on the database can be reused
    within a single request. A Session is created per request (get_session / session_scope), so this is
    request-scoped and never serves a stale answer to a later request. Rendering the Run tab calls
    target_choices() and detected_tech() dozens of times with the same arguments (once per panel, plus
    again in web_url_choices() and left_out()); memoising them here is most of the page's cost."""
    cache = getattr(session, "_rb_cache", None)
    if cache is None:
        cache = {}
        try:
            session._rb_cache = cache
        except (AttributeError, TypeError):
            pass   # if the Session won't take the attribute, every call just recomputes as before
    return cache


def module_allowed(engagement: Engagement, module: Module) -> bool:
    """Does the module belong to one of the groups this engagement's type offers (and, if it names
    engagement types, is this one of them)?"""
    kind = engagement_type(engagement)
    return module.group in GROUPS_FOR_TYPE[kind] and (not module.engagement_types or kind in module.engagement_types)


def check_module_allowed(engagement: Engagement, module: Module) -> None:
    if not module_allowed(engagement, module):
        raise ValueError(f"{module.name} isn't offered on {ENGAGEMENT_TYPES[engagement_type(engagement)]} "
                         f"engagements. Change the engagement's type to use it.")


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "engagement"


def engagement_folder(engagement: Engagement) -> Path:
    """Where an engagement's evidence goes. The default folder is named after the engagement when its
    first evidence is saved, and keeps that name if the engagement is renamed later."""
    if engagement.results_dir:
        return Path(engagement.results_dir).expanduser()
    existing = sorted(p for p in settings.results_dir.glob(f"*-{engagement.id}") if p.is_dir()
                      and re.fullmatch(rf"[a-z0-9-]*-{engagement.id}", p.name))
    if existing:
        return existing[0]
    return settings.results_dir / f"{slugify(engagement.name)}-{engagement.id}"


def scope_entries(session: Session, engagement_id: int) -> list[ScopeEntry]:
    return list(session.exec(select(ScopeEntry).where(ScopeEntry.engagement_id == engagement_id)
                             .order_by(ScopeEntry.id)))


def scope_targets(entries: Iterable[ScopeEntry]) -> list[Target]:
    """The scope entries as Targets. One saved by an older RunBook that is no longer accepted is left out:
    it allows nothing (see in_scope)."""
    targets = []
    for entry in entries:
        try:
            targets.append(normalise(entry.value))
        except ScopeError:
            continue
    return targets


def scope_domains(session: Session, engagement_id: int) -> list[str]:
    """The hostnames in scope: the choices of a tool that tests a domain (Module.needs_domain)."""
    return [str(t) for t in scope_targets(scope_entries(session, engagement_id)) if t.kind == "host"]


def identified(svc: Service) -> bool:
    """Did Nmap identify this service with service detection (-sV), rather than name it from the port?"""
    return svc.method == "probed"


# The target a sweep module (Module.sweep) is offered for every one of its services at once.
SWEEP_TARGET = "all-services"


def matching_services(session: Session, engagement: Engagement, module: Module) -> list[Service]:
    """Discovered services this module handles, by the name Nmap identified (never the port
    number, except for Module.accepts_guessed).
    Web services are left out: web modules get those as URLs. Scope isn't checked here."""
    rows = session.exec(select(Service).where(Service.engagement_id == engagement.id, col(Service.gone_job).is_(None),
                                              col(Service.protocol).in_(module.protocols))
                        .order_by(Service.host, Service.port))
    matched = [svc for svc in rows if (identified(svc) or module.accepts_guessed)
               and (module.accepts_service(svc.name, svc.tls) or svc.port in module.service_ports)
               and not ((module.target_type == "url" or module.skip_web_services) and svc.url)]
    if module.one_target_per_host:
        # The tool connects to the host, not a specific port (e.g. SMB on a Windows box with both
        # 139/netbios-ssn and 445/microsoft-ds open), so the command is identical for each matching
        # port and running on all of them just scans the host twice. Keep one target per host,
        # preferring the service whose name comes first in the module's service_names, then the lower
        # port (so SMB prefers 445/microsoft-ds over 139/netbios-ssn).
        order = {name: i for i, name in enumerate(module.service_names)}
        best: dict[str, Service] = {}
        for svc in matched:
            key = (order.get(svc.name.lower(), len(order)), svc.port)
            current = best.get(svc.host)
            if current is None or key < (order.get(current.name.lower(), len(order)), current.port):
                best[svc.host] = svc
        matched = [best[host] for host in dict.fromkeys(svc.host for svc in matched)]
    return matched


def offers_services(engagement: Engagement, module: Module) -> bool:
    """Is this module offered discovered services as host:port targets?"""
    if module.target_type == "service":
        return True
    return module.target_type == "url" and engagement_type(engagement) == "infra" and module.service_names != ()


def target_choices(session: Session, engagement: Engagement, module: Module) -> list[str]:
    """Targets offered in a module's dropdown. All are within scope.

    Web modules on a Web application engagement are offered the URLs in scope, http:// and https://
    on each in-scope hostname and IP, and the in-scope web services discovered by Nmap or httpx.
    On an External infrastructure engagement they're offered the URLs in scope and the discovered
    in-scope web services, but nothing is guessed: no http:// or https:// on in-scope hosts or IPs.
    Service modules are offered host:port for each in-scope service where Nmap identified one of
    the module's service names. The scope is never rescanned to find them."""
    cache = _request_cache(session).setdefault("target_choices", {})
    ckey = (engagement.id, module.id)
    if ckey in cache:
        return list(cache[ckey])   # a copy, so a caller can't mutate the cached list
    entries = scope_entries(session, engagement.id)
    guess_urls = engagement_type(engagement) == "web"   # http(s):// on in-scope hosts and IPs
    seen: dict[str, None] = {}   # in order, without repeats

    def add(value: str) -> None:
        try:
            target = parse_target(value)
        except ScopeError:
            return
        if in_scope(entries, target) and module.accepts_target(str(target)):
            seen.setdefault(str(target))

    for target in scope_targets(entries) if module.target_type in ("host", "url") else []:
        if module.target_type == "host":
            if target.kind in ("host", "ip", "network"):
                add(str(target))
        else:
            if target.kind == "url":
                add(str(target))
            elif target.kind in ("host", "ip") and guess_urls:
                host = f"[{target.host}]" if ":" in target.host else target.host
                add(f"https://{host}")
                add(f"http://{host}")
    if module.target_type == "url":
        services = session.exec(select(Service).where(Service.engagement_id == engagement.id,
                                                      Service.url != "", Service.in_scope == True,  # noqa: E712
                                                      col(Service.gone_job).is_(None))
                                .order_by(Service.host, Service.port))
        for svc in services:
            add(svc.url)
    if offers_services(engagement, module):
        for svc in matching_services(session, engagement, module):
            add(service_target(svc.host, svc.port))
    if module.cms:
        # CMS scanners are only offered web targets where WhatWeb or httpx detected their CMS. A page
        # they detected it on (e.g. after a redirect to /blog/) is offered too, if it's in scope.
        found = cms_found(session, engagement.id, module.cms)
        for url in found:
            add(url)
        seen = {t: None for t in seen if cms_for_target(t, found)}
    result = [SWEEP_TARGET, *seen] if (module.sweep and seen) else list(seen)  # sweep target first
    cache[ckey] = result
    return list(result)


def web_url_choices(session: Session, engagement: Engagement) -> list[str]:
    """In-scope web targets an authentication profile can apply to: the URLs any web tool that takes a
    profile is offered."""
    from app.registry import all_modules
    seen: dict[str, None] = {}
    for module in all_modules():
        if module.supports_auth and not module.cms and module_allowed(engagement, module):
            for target in target_choices(session, engagement, module):
                if "://" in target:
                    seen.setdefault(target)
    return list(seen)


def sweep_members(session: Session, engagement: Engagement, module: Module) -> list[str]:
    """The services a sweep module's "all services" target covers now."""
    return [t for t in target_choices(session, engagement, module) if t != SWEEP_TARGET]


def sweep_command_members(command: list[str]) -> list[str]:
    """The services a queued sweep job will scan: the comma-separated list after -u in its command."""
    for i, part in enumerate(command[:-1]):
        if part == "-u":
            return [t for t in command[i + 1].split(",") if t]
    return []


# --- CMS detection (for the CMS scanner modules) ---------------------------------------

def _tech_names(text: str, separator: str) -> set[str]:
    """Technology names, lower case: "WordPress:6.4.2, PHP" -> {"wordpress", "php"} with ", " and ":"."""
    return {item.split(":", 1)[0].strip().lower() for item in text.split(separator) if item.strip()}


def detected_tech(session: Session, engagement_id: int) -> dict[str, dict[str, set[str]]]:
    """Technologies WhatWeb and httpx detected, as {url: {technology: {"WhatWeb", "httpx"}}}.

    WhatWeb's are recorded on the URL it was run against and on the URL it reported (which differs
    after a redirect). httpx's are recorded on the discovered web service it probed."""
    from app.models import Finding
    cache = _request_cache(session).setdefault("detected_tech", {})
    if engagement_id in cache:
        return cache[engagement_id]
    found: dict[str, dict[str, set[str]]] = {}

    def record(url: str, names: set[str], source: str) -> None:
        try:
            target = parse_target(url)
        except ScopeError:
            return
        if target.kind != "url":
            return
        for name in names:
            found.setdefault(str(target), {}).setdefault(name, set()).add(source)

    rows = session.exec(select(Finding, Job.target).join(Job, Job.id == Finding.job_id)
                        .where(Finding.engagement_id == engagement_id, Finding.module == "whatweb"))
    for finding, job_target in rows:
        if not finding.title.startswith("Technologies detected"):
            continue
        names = {line.split(" · ", 1)[0].strip().lower() for line in finding.detail.splitlines() if line.strip()}
        record(finding.target, names, "WhatWeb")
        record(job_target, names, "WhatWeb")
    for svc in session.exec(select(Service).where(Service.engagement_id == engagement_id, Service.url != "",
                                                  Service.probe_tech != "")):
        record(svc.url, _tech_names(svc.probe_tech, ","), "httpx")
    cache[engagement_id] = found
    return found


def cms_found(session: Session, engagement_id: int, cms: tuple[str, ...]) -> dict[str, dict[str, set[str]]]:
    """The URLs where one of these CMSs was detected, as {url: {cms: sources}}."""
    result = {}
    for url, tech in detected_tech(session, engagement_id).items():
        hits = {name: sources for name, sources in tech.items() if name in cms}
        if hits:
            result[url] = hits
    return result


def cms_for_target(target: str, found: dict[str, dict[str, set[str]]]) -> dict[str, set[str]]:
    """The CMSs detected on a web target, as {cms: sources}. A detection on a URL covers that URL and
    the paths beneath it, on the same scheme, host and port: a CMS found at https://host also covers
    https://host/blog, but one found at https://host/blog doesn't cover https://host."""
    try:
        t = parse_target(target)
    except ScopeError:
        return {}
    if t.kind != "url":
        return {}
    hits: dict[str, set[str]] = {}
    for url, names in found.items():
        d = parse_target(url)
        base = d.path.rstrip("/")
        if (d.scheme, d.host, d.effective_port) != (t.scheme, t.host, t.effective_port):
            continue
        if base and t.path.rstrip("/") != base and not t.path.startswith(base + "/"):
            continue
        for name, sources in names.items():
            hits.setdefault(name, set()).update(sources)
    return hits


def cms_notes(session: Session, engagement: Engagement, module: Module) -> dict[str, str]:
    """For a CMS module's dropdown: what was detected on each target and by which tool,
    e.g. {"https://blog.example.com": "WordPress (WhatWeb, httpx)"}."""
    if not module.cms:
        return {}
    found = cms_found(session, engagement.id, module.cms)
    notes = {}
    for target in target_choices(session, engagement, module):
        hits = cms_for_target(target, found)
        notes[target] = "; ".join(f"{CMS_LABELS.get(name, name)} ({', '.join(sorted(src))})"
                                  for name, src in sorted(hits.items()))
    return notes


CMS_LABELS = {"wordpress": "WordPress", "drupal": "Drupal", "joomla": "Joomla", "silverstripe": "SilverStripe",
              "moodle": "Moodle", "magento": "Magento", "typo3": "TYPO3", "ghost": "Ghost"}


def service_at(session: Session, engagement_id: int, target: str,
               protocols: tuple[str, ...] = ("tcp",)) -> Service | None:
    """The discovered service behind a host:port target, if it is one."""
    try:
        t = parse_target(target)
    except ScopeError:
        return None
    if t.kind != "service":
        return None
    return session.exec(select(Service).where(Service.engagement_id == engagement_id, Service.host == t.host,
                                              Service.port == t.port, col(Service.protocol).in_(protocols))
                        .order_by(Service.protocol)).first()


def panel_subsets(engagement: Engagement, module: Module) -> dict[str, str]:
    """Which panels a module gets, as {group: subset}. A web module that is also offered non-web
    services (testssl.sh on infrastructure engagements) gets a second panel under Infrastructure for
    them; its Web panel keeps the web targets. subset is "" (all), "web" or "services"."""
    if not module_allowed(engagement, module):
        return {}
    if offers_services(engagement, module) and module.target_type == "url":
        return {"web": "web", "infra": "services"}
    return {module.group: ""}


def in_subset(targets: list[str], subset: str) -> list[str]:
    if subset == "web":
        return [t for t in targets if "://" in t]
    if subset == "services":
        return [t for t in targets if "://" not in t]
    return targets


def run_all_label(engagement: Engagement, module: Module, subset: str = "") -> str:
    """What "Run on all N discovered ... services" calls this panel's targets, or "" if not offered."""
    if module.sweep:
        return ""   # the sweep target already covers every service
    if module.target_type == "service" or subset == "services":
        return module.service_label or "/".join(module.service_names)
    return {"url": "web", "host": "host"}.get(module.target_type, "")


@dataclass
class Prepared:
    target: str
    options: dict[str, str]
    command: list[str]
    warnings: list[str]
    allowed: bool
    reason: str
    blocked: list[str]          # why the job can't run yet (e.g. no wordlists); empty when it can
    installed: bool = True      # the tool is on PATH; Run is disabled when it isn't
    auth_profile: AuthProfile | None = None             # the authentication profile chosen, if any
    auth_choices: list[tuple[int, str]] = field(default_factory=list)   # (id, label) offered for this target


def prepare(session: Session, engagement: Engagement, module: Module, target: str,
            submitted: dict[str, str], use_defaults: bool = False, for_display: bool = False,
            auth: str = "") -> Prepared:
    """Validate a module request and build its command. Used for both the preview and the real run.
    for_display lets the panel and preview show an option that has no choices yet (such as no
    wordlists installed) instead of failing; the job itself is still refused in that case.
    auth is the id of an authentication profile to run with; "" (the default) runs unauthenticated."""
    check_module_allowed(engagement, module)
    choices = target_choices(session, engagement, module)
    if not choices:
        raise ValueError(no_targets_message(engagement, module, session))
    if not target:
        target = choices[0]
    members: list[str] = []
    if module.sweep and target == SWEEP_TARGET:
        # Every service in the sweep is checked, as if each were run on its own.
        members = sweep_members(session, engagement, module)
        entries = scope_entries(session, engagement.id)
        checks = [check_target(engagement, entries, m) for m in members]
        refused = next((c for c in checks if not c.allowed), None)
        result = refused or ScopeResult(True, f"Allowed: {len(members)} services in scope", target)
    else:
        try:
            target = str(parse_target(target))
        except ScopeError as exc:
            raise ValueError(f"Invalid target: {exc}") from exc
        if target not in choices:
            raise ValueError(f"{target} isn't one of this module's in-scope targets")
        result = check_target(engagement, scope_entries(session, engagement.id), target)
    domains = scope_domains(session, engagement.id)
    options = module.resolve_options(submitted, use_defaults, allow_missing=for_display, domains=domains)
    blocked = [opt.empty_message or f"No choices available for '{opt.label}'"
               for opt in module.options_for(domains) if not opt.choices]
    blocked += module.blocked(options)
    svc = service_at(session, engagement.id, target, module.protocols)
    detected = sorted(cms_for_target(target, cms_found(session, engagement.id, module.cms))) if module.cms else []
    crawl_job, crawl_file = latest_crawl(session, engagement.id, target) if module.wants_crawl else (None, "")
    entries = scope_entries(session, engagement.id)
    offered = auth_profiles_for(session, engagement, module, target)
    profile = None
    if auth:
        profile = next((p for p in offered if str(p.id) == str(auth)), None)
        if profile is None:
            raise ValueError("That authentication profile isn't offered for this target")
        reason = auth_unusable(profile, engagement)
        if reason:
            blocked.append(reason)
    ctx = Context(proxy=engagement.proxy if module.supports_proxy else "",
                  web_services=web_services_on(session, engagement.id, target) if module.target_type == "host" else [],
                  service_name=svc.name if svc else "", service_tls=bool(svc and svc.tls), detected_cms=detected,
                  sweep_targets=members, crawl_file=crawl_file, crawl_job=crawl_job,
                  allowed=lambda other: check_target(engagement, entries, other).allowed,
                  exclude_paths=exclude_list(profile))
    command = module.build_command(target, options, ctx)
    if profile is not None:
        # Placeholders for the header values; the job runner fills in the real ones when the tool starts.
        extra = module.auth_args(placeholder_headers(profile) if not profile.cleared else [])
        if ctx.exclude_paths:
            extra += module.exclude_args(target, ctx.exclude_paths)
        command = command[:1] + extra + command[1:]

    warnings = []
    installed = module.installed()
    if module.target_type == "url" and module.id != "wafw00f" and "://" in target:
        wafs = detected_wafs(session, engagement.id, target)
        if wafs:
            warnings.append(f"wafw00f detected a WAF in front of this target ({', '.join(wafs)}). Expect blocked "
                            "requests and misleading results; consider a lower request rate.")
    if engagement.proxy and not module.supports_proxy:
        warnings.append("This tool can't use the engagement's proxy, so its traffic won't appear in Burp")
    elif engagement.proxy and "://" not in target and module.target_type != "host":
        warnings.append("This is a non-web service, so its traffic isn't sent through the engagement's proxy")
    warnings += module.notes(target, options, ctx)
    if profile is not None:
        warnings += auth_notes(module, profile)
    return Prepared(target, options, command, warnings, result.allowed, result.reason, blocked,
                    installed, profile, [(p.id, auth_choice_label(p, engagement)) for p in offered])


def latest_crawl(session: Session, engagement_id: int, target: str) -> tuple[int | None, str]:
    """(job id, path of katana.jsonl) of the latest finished Katana job whose crawl covers this web target:
    the same scheme, host and port, crawled from the target's path or one above it. Katana stays beneath
    the URL it starts from, so a crawl of https://host covers https://host/app, but not the reverse."""
    try:
        t = parse_target(target)
    except ScopeError:
        return None, ""
    if t.kind != "url":
        return None, ""
    jobs = session.exec(select(Job).where(Job.engagement_id == engagement_id, Job.module == "katana",
                                          Job.status == "finished").order_by(col(Job.id).desc()))
    for job in jobs:
        try:
            k = parse_target(job.target)
        except ScopeError:
            continue
        if k.kind != "url" or (k.scheme, k.host, k.effective_port) != (t.scheme, t.host, t.effective_port):
            continue
        base = k.path.rstrip("/")
        if base and t.path.rstrip("/") != base and not t.path.startswith(base + "/"):
            continue
        path = Path(job.folder) / "katana.jsonl" if job.folder else None
        if path and path.is_file():
            return job.id, str(path)
    return None, ""


def check_command_targets(engagement: Engagement, entries: list[ScopeEntry], module: Module,
                          command: list[str]) -> str:
    """Scope and dates for anything else the command touches (Module.command_targets). Returns a reason, or ""."""
    for other in module.command_targets(command):
        result = check_target(engagement, entries, other)
        if not result.allowed:
            return f"{other}: {result.reason}"
    return ""


def has_url_entries(session: Session, engagement_id: int) -> bool:
    """Does the scope list any full URLs? On infrastructure engagements these are web targets too."""
    return any(t.kind == "url" for t in scope_targets(scope_entries(session, engagement_id)))


def has_web_services(session: Session, engagement_id: int) -> tuple[bool, bool]:
    """(any web service discovered, any of them in scope)"""
    found = list(session.exec(select(Service.in_scope).where(Service.engagement_id == engagement_id, col(Service.gone_job).is_(None),
                                                              Service.url != "")))
    return bool(found), any(found)


def no_targets_message(engagement: Engagement, module: Module, session: Session | None = None,
                       subset: str = "") -> str:
    """Shown in a panel that has no targets to offer."""
    if subset == "services":
        return (f"No TLS services discovered yet. Run Nmap first: {module.name} is offered the in-scope services "
                "where Nmap identifies TLS, or a protocol that can upgrade to it with STARTTLS.")
    if module.target_type == "service" and module.no_targets_text:
        return module.no_targets_text
    if module.target_type == "service":
        label = module.service_label or "matching"
        names = ", ".join(module.service_names)
        scan = ("Nmap" if "udp" not in module.protocols else "Nmap UDP" if module.protocols == ("udp",)
                else "Nmap or Nmap UDP")
        if session is not None:
            services = list(session.exec(select(Service).where(Service.engagement_id == engagement.id)))
            named = [s for s in services if s.protocol in module.protocols and module.accepts_service(s.name, s.tls)]
            if named and not any(identified(s) for s in named):
                return (f"Nmap named {len(named)} port(s) {names} from the port number only. Run {scan} with "
                        f"service detection on to confirm them; {module.name} only uses identified services.")
            if [s for s in services if s.method]:
                return (f"Nmap hasn't identified an in-scope {label} service ({names}). Run {scan} on more "
                        "hosts or ports if you expect one.")
        return f"Run {scan} first. {module.name} is offered the in-scope services where it identifies {names}."
    if module.no_targets_text:
        return module.no_targets_text
    if module.target_type == "host":
        return "No suitable targets in scope. Add a hostname or IP to scope."
    if engagement_type(engagement) == "infra":
        if module.id == "testssl":
            return "No https:// URLs in scope and no HTTPS web services discovered yet. Run Nmap first."
        return "No URLs in scope and no in-scope web services discovered yet. Run Nmap first."
    if module.id == "testssl":
        return "No suitable targets in scope. Add an https:// URL, hostname or IP to scope."
    return "No suitable targets in scope. Add a URL, hostname or IP to scope."


def start_check(session: Session, engagement: Engagement, module: Module, target: str) -> str:
    """Checks repeated when a queued job is due to start, beyond scope and dates: the engagement's
    type may have changed, or the target may no longer be offered. Returns a reason, or ""."""
    if not module_allowed(engagement, module):
        return (f"{module.name} isn't offered on {ENGAGEMENT_TYPES[engagement_type(engagement)]} "
                "engagements (the engagement's type was changed)")
    if target not in target_choices(session, engagement, module):
        return f"{target} is no longer one of {module.name}'s targets on this engagement"
    return ""


def queued_job_check(session: Session, engagement: Engagement, module: Module, target: str,
                     command: list[str]) -> str:
    """Everything checked again when a queued job is due to start: scope, dates and start_check.
    A sweep job is checked for each service in its command, so nothing outside scope is ever scanned,
    even if the scope changed while it waited. Returns a reason, or ""."""
    entries = scope_entries(session, engagement.id)
    if module.sweep and target == SWEEP_TARGET:
        if not module_allowed(engagement, module):
            return start_check(session, engagement, module, target)
        current = set(sweep_members(session, engagement, module))
        members = sweep_command_members(command)
        if not members:
            return "the job's command lists no services"
        for member in members:
            result = check_target(engagement, entries, member)
            if not result.allowed:
                return f"{member}: {result.reason}"
            if member not in current:
                return f"{member} is no longer one of {module.name}'s targets on this engagement"
        return ""
    result = check_target(engagement, entries, target)
    if not result.allowed:
        return result.reason
    return start_check(session, engagement, module, target) or check_command_targets(engagement, entries, module,
                                                                                         command)


def running_job_check(entries: list[ScopeEntry], engagement: Engagement, module: Module | None, target: str,
                      command: list[str]) -> str:
    """Why a job that is running may no longer touch what it is scanning: scope and dates only. "" if it may."""
    if module and module.sweep and target == SWEEP_TARGET:
        for member in sweep_command_members(command):
            result = check_target(engagement, entries, member)
            if not result.allowed:
                return f"{member}: {result.reason}"
        return ""
    result = check_target(engagement, entries, target)
    if not result.allowed:
        return result.reason
    return check_command_targets(engagement, entries, module, command) if module else ""


def web_services_on(session: Session, engagement_id: int, target: str) -> list[str]:
    """In-scope web service URLs already discovered on a host, IP or network target."""
    try:
        t = normalise(target)
    except ScopeError:
        return []
    network = ipaddress.ip_network(t.host) if t.kind == "network" else None
    urls = []
    for svc in session.exec(select(Service).where(Service.engagement_id == engagement_id, Service.url != "",
                                                  Service.in_scope == True,  # noqa: E712
                                                  col(Service.gone_job).is_(None))
                            .order_by(Service.host, Service.port)):
        if network is not None:
            try:
                if ipaddress.ip_address(svc.host) not in network:
                    continue
            except ValueError:
                continue
        elif svc.host != t.host:
            continue
        urls.append(svc.url)
    return urls


def detected_wafs(session: Session, engagement_id: int, target: str) -> list[str]:
    """WAFs found by the latest finished wafw00f job on this exact target."""
    from app.models import Finding
    job = session.exec(select(Job).where(Job.engagement_id == engagement_id, Job.module == "wafw00f",
                                         Job.target == target, Job.status == "finished")
                       .order_by(col(Job.id).desc())).first()
    if not job:
        return []
    names = []
    for f in session.exec(select(Finding).where(Finding.job_id == job.id)):
        if f.title.startswith("WAF detected: "):
            names.append(f.title[len("WAF detected: "):])
    return names


def service_notes(session: Session, engagement_id: int) -> dict[str, str]:
    """Short httpx results for web service URLs, shown next to targets in the dropdowns."""
    notes = {}
    for svc in session.exec(select(Service).where(Service.engagement_id == engagement_id, Service.url == "")
                            .order_by(col(Service.protocol).desc())):   # TCP last, so it wins on a shared port
        label = " ".join(p for p in (svc.name + (" (TLS)" if svc.tls else ""), svc.product, svc.version) if p)
        if label:
            notes[service_target(svc.host, svc.port)] = label
    for svc in session.exec(select(Service).where(Service.engagement_id == engagement_id, Service.url != "")):
        if svc.probe_live is True:
            notes[svc.url] = f"HTTP {svc.probe_status}" + (f" · {svc.probe_title}" if svc.probe_title else "")
        elif svc.probe_live is False:
            notes[svc.url] = "no HTTP response"
    return notes


def command_text(command: list[str]) -> str:
    return shlex.join(command)


def auth_notes(module: Module, profile: AuthProfile) -> list[str]:
    """Notes under the command preview when a job runs with an authentication profile."""
    every = f"every {profile.interval} minutes while it runs, " if profile.interval else ""
    if profile.mode == "burp":
        notes = [f"Runs as {profile.name}: no session headers are added, because Burp's session handling rules add "
                 "them. Make sure the rule's scope includes this tool's traffic."]
    else:
        notes = [f"Runs as {profile.name}."]
    if profile.check_url:
        notes[0] += (f" The session is checked before the job starts, {every}and after it ends. If it expires, "
                     f"the job {'is stopped' if profile.on_expiry == 'stop' else 'records when'}.")
    else:
        notes[0] += " This profile has no logged-in check, so RunBook can't tell if the session expires."
    paths = exclude_list(profile)
    if paths and module.excludes_paths:
        notes.append(f"Never requests: {', '.join(paths)}.")
    elif paths:
        notes.append(f"{module.name} can't be told to skip paths, so it may request {', '.join(paths)} and end the "
                     "session or change data.")
    return notes


def create_job(session: Session, engagement: Engagement, module: Module, target: str,
               submitted: dict[str, str], auth: str = "") -> Job:
    """Run every check, then save a queued job. Raises ValueError with a reason if anything fails."""
    prepared = prepare(session, engagement, module, target, submitted, auth=auth)
    if not prepared.allowed:
        raise ValueError(prepared.reason)
    if not module.installed():
        raise ValueError(f"{module.binary} is not installed or not on PATH")
    if prepared.blocked:
        raise ValueError(prepared.blocked[0])
    reason = check_command_targets(engagement, scope_entries(session, engagement.id), module, prepared.command)
    if reason:
        raise ValueError(reason)
    profile = prepared.auth_profile
    job = Job(
        engagement_id=engagement.id, module=module.id, target=prepared.target,
        options=json.dumps(prepared.options), command=json.dumps(prepared.command),
        auth_profile_id=profile.id if profile else None, auth_name=profile.name if profile else "",
        auth_mode=profile.mode if profile else "",
    )
    session.add(job)
    session.commit()
    session.refresh(job)
    log_activity(session, engagement.id, "job queued",
                 f"Job #{job.id} {module.name} on {job.target}" + (f" as {profile.name}" if profile else "")
                 + f": {command_text(prepared.command)}")
    question = module.confirmation(prepared.options)
    if question:
        log_activity(session, engagement.id, "exploitation confirmed",
                     f"Job #{job.id} {module.name} on {job.target}. You were asked: {question} You said yes.")
    return job


def needs_confirmation(module: Module, submitted: dict[str, str], confirmed: str) -> str:
    """The question still to be answered before these options may run, or ""."""
    try:
        options = module.resolve_options(submitted, allow_missing=True)
    except ValueError:
        return ""      # not a valid request: create_job says why
    return "" if confirmed == "yes" else module.confirmation(options)


@dataclass
class DeleteResult:
    jobs: int
    findings: int
    folders_deleted: int
    evidence_root: Path


def delete_engagement(session: Session, engagement: Engagement, delete_evidence: bool) -> DeleteResult:
    """Remove an engagement and everything RunBook holds about it.

    Raw evidence on disk is kept unless delete_evidence is set. Even then, only the job folders
    RunBook created are removed (plus folders left empty by that), never anything else in the
    results folder, which may be a folder the user also keeps other files in.
    """
    from app.models import Activity, Finding  # local import keeps the top of the file short

    active = session.exec(select(Job).where(Job.engagement_id == engagement.id,
                                            Job.status.in_(("queued", "running")))).first()
    if active:
        raise ValueError("This engagement has a queued or running job. Stop it before deleting the engagement.")

    root = engagement_folder(engagement)
    jobs = list(session.exec(select(Job).where(Job.engagement_id == engagement.id)))
    folders = [Path(j.folder) for j in jobs if j.folder]
    finding_count = 0
    for model in (Finding, Service, Job, ScopeEntry, AuthProfile, Activity):
        for row in session.exec(select(model).where(model.engagement_id == engagement.id)):
            finding_count += model is Finding
            session.delete(row)
    session.delete(engagement)
    session.commit()

    removed = 0
    if delete_evidence:
        for folder in folders:
            # Only touch folders that look like RunBook job folders.
            if folder.is_dir() and re.fullmatch(r"\d{4}-\d{2}-\d{2}_\d{6}_job\d+", folder.name):
                shutil.rmtree(folder)
                removed += 1
                for parent in (folder.parent, folder.parent.parent):
                    try:
                        parent.rmdir()  # only succeeds if empty
                    except OSError:
                        break
    return DeleteResult(len(jobs), finding_count, removed, root)
