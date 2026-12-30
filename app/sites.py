"""Which web targets "Run on all" leaves out: the ones that httpx has shown lead nowhere.

On web application engagements most web targets are worked out from the scope (http:// and https:// on each
hostname and IP), so some don't exist. Once httpx has checked them, the ones that redirect to another target,
didn't answer or weren't checked move to the end of each tool's target menu. They can still be chosen there.
On infrastructure engagements nothing is guessed, so a web service httpx hasn't checked yet isn't left out."""
from __future__ import annotations

from urllib.parse import urljoin

from sqlmodel import Session, col, select

from app.core import engagement_type, in_subset, panel_subsets, scope_entries, target_choices
from app.models import Engagement, Finding, Job, Service
from app.registry import all_modules
from app.scope import ScopeError, normalise, parse_target


def _beneath(target: str, site: str) -> bool:
    """Is a URL the site itself, or a path beneath it?"""
    try:
        a, b = parse_target(target), parse_target(site)
    except ScopeError:
        return False
    base = b.path.rstrip("/")
    return ((a.scheme, a.host, a.effective_port) == (b.scheme, b.host, b.effective_port)
            and (not base or a.path.rstrip("/") == base or a.path.startswith(base + "/")))


def _redirects(session: Session, engagement_id: int) -> dict[str, str]:
    """{url: where httpx was redirected to}, from its latest findings."""
    found = {}
    for f in session.exec(select(Finding).where(Finding.engagement_id == engagement_id, Finding.module == "httpx")
                          .order_by(col(Finding.id))):
        to = next((line[len("Redirects to: "):] for line in f.detail.splitlines() if line.startswith("Redirects to: ")), "")
        found[f.target] = urljoin(f.target, to) if to else ""
    return found


def left_out(session: Session, engagement: Engagement) -> dict[str, str]:
    """{web target: why "Run on all" leaves it out}. Never one that's in the scope as a URL, or that a web tool
    has finished on."""
    services = {s.url: s for s in session.exec(select(Service).where(Service.engagement_id == engagement.id,
                                                                    Service.url != ""))}
    if not any(s.probe_live is not None for s in services.values()):
        return {}
    modules = [m for m in all_modules() if m.group == "web" and "web" in panel_subsets(engagement, m)]
    urls = list(dict.fromkeys(t for m in modules if not m.cms
                              for t in in_subset(target_choices(session, engagement, m), "web")))
    keep = set(session.exec(select(Job.target).where(Job.engagement_id == engagement.id, Job.status == "finished",
                                                     Job.parse_status == "ok", col(Job.module).in_([m.id for m in modules]))))
    for entry in scope_entries(session, engagement.id):
        try:
            keep.add(str(normalise(entry.value)))
        except ScopeError:
            continue
    guessed = engagement_type(engagement) == "web"
    redirects = _redirects(session, engagement.id)
    out, leads = {}, {}
    for url in urls:
        live = services[url].probe_live if url in services else None
        if url in keep:
            continue
        if live is None and guessed:
            out[url] = "not checked by httpx"
        elif live is False:
            out[url] = "no HTTP response"
        elif live and redirects.get(url) and not _beneath(redirects[url], url):
            leads[url] = redirects[url]
    # A redirect is only left out if where it leads is itself run on
    main = [u for u in urls if u not in out and u not in leads]
    for url, to in leads.items():
        site = next((u for u in main if _beneath(to, u)), "")
        if site:
            out[url] = f"redirects to {site}"
    return out
