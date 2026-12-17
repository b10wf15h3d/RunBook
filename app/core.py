"""Engagement logic shared by the routes and the job runner."""
from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from pathlib import Path

from sqlmodel import Session, select

from app.config import settings
from app.db import log_activity
from app.models import Engagement, Job, ScopeEntry, Service
from app.scope import ScopeError, check_target, in_scope, normalise
from modules.base import Context, Module


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "engagement"


def engagement_folder(engagement: Engagement) -> Path:
    if engagement.results_dir:
        return Path(engagement.results_dir).expanduser()
    return settings.results_dir / f"{slugify(engagement.name)}-{engagement.id}"


def scope_entries(session: Session, engagement_id: int) -> list[ScopeEntry]:
    return list(session.exec(select(ScopeEntry).where(ScopeEntry.engagement_id == engagement_id)
                             .order_by(ScopeEntry.id)))


def target_choices(session: Session, engagement: Engagement, module: Module) -> list[tuple[str, bool]]:
    """Targets offered in a module's dropdown, as (target, production). All are within scope."""
    entries = scope_entries(session, engagement.id)
    seen: dict[str, bool] = {}

    def add(value: str) -> None:
        try:
            target = normalise(value)
        except ScopeError:
            return
        matched, production = in_scope(entries, target)
        if matched and module.accepts_target(str(target)) and str(target) not in seen:
            seen[str(target)] = production

    for entry in entries:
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


def prepare(session: Session, engagement: Engagement, module: Module, target: str,
            submitted: dict[str, str], use_defaults: bool = False) -> Prepared:
    """Validate a module request and build its command. Used for both the preview and the real run."""
    choices = dict(target_choices(session, engagement, module))
    if not choices:
        raise ValueError("No in-scope targets suit this module. Add some to the engagement's scope.")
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
    options = module.resolve_options(submitted, production, use_defaults)
    ctx = Context(proxy=engagement.proxy if module.supports_proxy else "", production=production)
    command = module.build_command(target, options, ctx)

    warnings = []
    if not module.installed():
        warnings.append(f"{module.binary} is not installed or not on PATH")
    if engagement.proxy and not module.supports_proxy:
        warnings.append("This tool can't use the engagement's proxy, so its traffic won't appear in Burp")
    return Prepared(target, options, command, production, warnings, result.allowed, result.reason)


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
