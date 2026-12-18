"""Engagement logic shared by the routes and the job runner."""
from __future__ import annotations

import ipaddress
import json
import re
import shlex
import shutil
from dataclasses import dataclass
from pathlib import Path

from sqlmodel import Session, col, select

from app.config import settings
from app.db import log_activity
from app.models import Engagement, Job, ScopeEntry, Service
from app.scope import ScopeError, check_target, in_scope, normalise
from modules.base import Context, Module


# Engagement types, and the groups of module panels each one offers, in the order they're shown.
ENGAGEMENT_TYPES = {"web": "Web application", "infra": "External infrastructure"}
GROUP_LABELS = {"discovery": "Discovery", "web": "Web", "infra": "Infrastructure"}
GROUPS_FOR_TYPE = {"web": ("discovery", "web"), "infra": ("discovery", "infra", "web")}


def engagement_type(engagement: Engagement) -> str:
    return engagement.kind if engagement.kind in ENGAGEMENT_TYPES else "web"


def module_allowed(engagement: Engagement, module: Module) -> bool:
    """Does the module belong to one of the groups this engagement's type offers?"""
    return module.group in GROUPS_FOR_TYPE[engagement_type(engagement)]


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


def target_choices(session: Session, engagement: Engagement, module: Module) -> list[tuple[str, bool]]:
    """Targets offered in a module's dropdown, as (target, production). All are within scope.

    Web modules on a Web application engagement are offered the URLs in scope, http:// and https://
    on each in-scope hostname and IP, and the in-scope web services discovered by Nmap or httpx.
    On an External infrastructure engagement they're offered only the discovered in-scope web
    services: nothing is guessed from the scope entries."""
    entries = scope_entries(session, engagement.id)
    from_scope = module.target_type == "host" or engagement_type(engagement) == "web"
    seen: dict[str, bool] = {}

    def add(value: str) -> None:
        try:
            target = normalise(value)
        except ScopeError:
            return
        matched, production = in_scope(entries, target)
        if matched and module.accepts_target(str(target)) and str(target) not in seen:
            seen[str(target)] = production

    for entry in entries if from_scope else []:
        target = normalise(entry.value)
        if module.target_type == "host":
            if target.kind in ("host", "ip", "network"):
                add(str(target))
        else:
            if target.kind == "url":
                add(str(target))
            elif target.kind in ("host", "ip"):
                host = f"[{target.host}]" if ":" in target.host else target.host
                add(f"https://{host}")
                add(f"http://{host}")
    if module.target_type == "url":
        services = session.exec(select(Service).where(Service.engagement_id == engagement.id,
                                                      Service.url != "", Service.in_scope == True)  # noqa: E712
                                .order_by(Service.host, Service.port))
        for svc in services:
            add(svc.url)
    return list(seen.items())


@dataclass
class Prepared:
    target: str
    options: dict[str, str]
    command: list[str]
    production: bool
    warnings: list[str]
    allowed: bool
    reason: str
    blocked: list[str]          # why the job can't run yet (e.g. no wordlists); empty when it can
    installed: bool = True      # the tool is on PATH; Run is disabled when it isn't


def prepare(session: Session, engagement: Engagement, module: Module, target: str,
            submitted: dict[str, str], use_defaults: bool = False, for_display: bool = False) -> Prepared:
    """Validate a module request and build its command. Used for both the preview and the real run.
    for_display lets the panel and preview show an option that has no choices yet (such as no
    wordlists installed) instead of failing; the job itself is still refused in that case."""
    check_module_allowed(engagement, module)
    choices = dict(target_choices(session, engagement, module))
    if not choices:
        raise ValueError(no_targets_message(engagement, module))
    if not target:
        target = next(iter(choices))
    try:
        target = str(normalise(target))
    except ScopeError as exc:
        raise ValueError(f"Invalid target: {exc}") from exc
    if target not in choices:
        raise ValueError(f"{target} isn't one of this module's in-scope targets")

    result = check_target(engagement, scope_entries(session, engagement.id), target)
    production = result.production
    options = module.resolve_options(submitted, production, use_defaults, allow_missing=for_display)
    blocked = [opt.empty_message or f"No choices available for '{opt.label}'"
               for opt in module.options() if not opt.choices]
    ctx = Context(proxy=engagement.proxy if module.supports_proxy else "", production=production,
                  web_services=web_services_on(session, engagement.id, target) if module.target_type == "host" else [])
    command = module.build_command(target, options, ctx)

    warnings = []
    installed = module.installed()
    if module.target_type == "url" and module.id != "wafw00f":
        wafs = detected_wafs(session, engagement.id, target)
        if wafs:
            warnings.append(f"wafw00f detected a WAF in front of this target ({', '.join(wafs)}). Expect blocked "
                            "requests and misleading results; consider a lower request rate.")
    if engagement.proxy and not module.supports_proxy:
        warnings.append("This tool can't use the engagement's proxy, so its traffic won't appear in Burp")
    return Prepared(target, options, command, production, warnings, result.allowed, result.reason, blocked,
                    installed)


def has_web_services(session: Session, engagement_id: int) -> tuple[bool, bool]:
    """(any web service discovered, any of them in scope)"""
    found = list(session.exec(select(Service.in_scope).where(Service.engagement_id == engagement_id,
                                                              Service.url != "")))
    return bool(found), any(found)


def no_targets_message(engagement: Engagement, module: Module) -> str:
    """Shown in a panel that has no targets to offer."""
    if module.target_type == "host":
        return "No suitable targets in scope. Add a hostname or IP to scope."
    if engagement_type(engagement) == "infra":
        if module.id == "testssl":
            return "No HTTPS web services discovered yet. Run Nmap, then httpx."
        return "No in-scope web services discovered yet. Run Nmap first."
    if module.id == "testssl":
        return "No suitable targets in scope. Add an https:// URL, hostname or IP to scope."
    return "No suitable targets in scope. Add a URL, hostname or IP to scope."


def start_check(session: Session, engagement: Engagement, module: Module, target: str) -> str:
    """Checks repeated when a queued job is due to start, beyond scope and dates: the engagement's
    type may have changed, or the target may no longer be offered. Returns a reason, or ""."""
    if not module_allowed(engagement, module):
        return (f"{module.name} isn't offered on {ENGAGEMENT_TYPES[engagement_type(engagement)]} "
                "engagements (the engagement's type was changed)")
    if target not in dict(target_choices(session, engagement, module)):
        return f"{target} is no longer one of {module.name}'s targets on this engagement"
    return ""


def web_services_on(session: Session, engagement_id: int, target: str) -> list[str]:
    """In-scope web service URLs already discovered on a host, IP or network target."""
    try:
        t = normalise(target)
    except ScopeError:
        return []
    network = ipaddress.ip_network(t.host) if t.kind == "network" else None
    urls = []
    for svc in session.exec(select(Service).where(Service.engagement_id == engagement_id, Service.url != "",
                                                  Service.in_scope == True)  # noqa: E712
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
    for svc in session.exec(select(Service).where(Service.engagement_id == engagement_id, Service.url != "")):
        if svc.probe_live is True:
            notes[svc.url] = f"HTTP {svc.probe_status}" + (f" · {svc.probe_title}" if svc.probe_title else "")
        elif svc.probe_live is False:
            notes[svc.url] = "no HTTP response"
    return notes


def command_text(command: list[str]) -> str:
    return shlex.join(command)


def create_job(session: Session, engagement: Engagement, module: Module, target: str,
               submitted: dict[str, str]) -> Job:
    """Run every check, then save a queued job. Raises ValueError with a reason if anything fails."""
    prepared = prepare(session, engagement, module, target, submitted)
    if not prepared.allowed:
        raise ValueError(prepared.reason)
    if not module.installed():
        raise ValueError(f"{module.binary} is not installed or not on PATH")
    job = Job(
        engagement_id=engagement.id, module=module.id, target=prepared.target,
        options=json.dumps(prepared.options), command=json.dumps(prepared.command),
    )
    session.add(job)
    session.commit()
    session.refresh(job)
    log_activity(session, engagement.id, "job queued",
                 f"Job #{job.id} {module.name} on {job.target}: {command_text(prepared.command)}")
    return job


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
    for model in (Finding, Service, Job, ScopeEntry, Activity):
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
