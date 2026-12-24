"""The sites on the Run tab: choose one, and every web tool runs on it.

A site is an address the web tools are offered. On web application engagements most are worked out from the
scope (http:// and https:// on each hostname and IP), so some lead nowhere. Once httpx has checked them, the
ones that redirect to another site, didn't answer or weren't checked are listed apart, closed. On infrastructure
engagements nothing is guessed, so a web service httpx hasn't checked yet stays in the main list. An address that's in the
scope as a URL, or that a tool has finished on, always stays in the main list."""
from __future__ import annotations

from urllib.parse import urljoin

from sqlmodel import Session, col, select

from app.core import engagement_type, scope_entries
from app.merge import merge_findings
from app.models import Engagement, Finding, Service
from app.scope import ScopeError, normalise, parse_target
from app.views import host_of

# Why a site is listed apart: (state, label for one, label for several, what a confirmation calls them)
APART = (("redirect", "redirects to a site above", "redirect to a site above", "redirecting"),
         ("unchecked", "not checked by httpx yet", "not checked by httpx yet", "not checked by httpx"),
         ("down", "with no response", "with no response", "with no response"))


def _beneath(target: str, site: str) -> bool:
    """Is a URL the site itself, or a path beneath it?"""
    a, b = parse_target(target), parse_target(site)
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


def _unrated(findings: list[Finding]) -> int:
    return sum(1 for i in merge_findings(findings) if i.severity == "unrated")


def web_sites(session: Session, engagement: Engagement, panels: list[dict]) -> dict:
    """The sites, and for each web panel what it can run on and has done on each. Needs the panels' "done"."""
    urls = list(dict.fromkeys(t for p in panels if not p["module"].cms for t in p["targets"]))

    def site_of(target: str) -> str:
        """The site a target belongs to: itself, or for a CMS found beneath a site, that site."""
        return target if target in urls else max((u for u in urls if _beneath(target, u)), key=len, default="")

    for target in [t for p in panels for t in p["targets"]]:
        if not site_of(target):
            urls.append(target)
    services = {s.url: s for s in session.exec(select(Service).where(Service.engagement_id == engagement.id,
                                                                    Service.url != ""))}
    entered = set()
    for entry in scope_entries(session, engagement.id):
        try:
            entered.add(str(normalise(entry.value)))
        except ScopeError:
            continue

    # What each tool has done, and what's left to rate in its latest job on each target
    job_ids = {job for p in panels for job in p["done"].values()}
    by_job: dict[int, list[Finding]] = {}
    if job_ids:
        for f in session.exec(select(Finding).where(Finding.engagement_id == engagement.id, Finding.triage != "false_positive")):
            if f.job_id in job_ids:
                by_job.setdefault(f.job_id, []).append(f)
    tools: dict[str, dict] = {}
    found: dict[str, list[Finding]] = {u: [] for u in urls}
    wafs: dict[str, str] = {}
    for p in panels:
        per_site = tools[p["key"]] = {}
        for target in p["targets"]:
            site = site_of(target)
            info = per_site.setdefault(site, {"targets": [], "done": [], "job": 0, "rate": 0})
            info["targets"].append(target)
            job = p["done"].get(target)
            if job:
                info["done"].append(target)
                info["job"] = max(info["job"], job)
                info["rate"] += _unrated(by_job.get(job, []))
                found[site] += by_job.get(job, [])
                if p["module"].id == "wafw00f":
                    names = [f.title[len("WAF detected: "):] for f in by_job.get(job, []) if f.title.startswith("WAF detected: ")]
                    # "Cloudflare (Cloudflare Inc.)" is enough as Cloudflare; Generic only matters on its own
                    names = [n.split(" (")[0] for n in names if n != "Generic"] or names
                    if names:
                        wafs[site] = ", ".join(names)

    redirects = _redirects(session, engagement.id)
    probed = any(services[u].probe_live is not None for u in urls if u in services)
    guessed = engagement_type(engagement) == "web"
    sites = []
    for url in urls:
        svc = services.get(url)
        offered = [per_site[url] for per_site in tools.values() if url in per_site]
        done = sum(len(i["done"]) == len(i["targets"]) for i in offered)
        live = svc.probe_live if svc else None
        to = redirects.get(url, "") if live else ""
        try:
            leads = next((u for u in urls if u != url and not _beneath(to, url) and _beneath(to, u)), "") if to else ""
        except ScopeError:
            leads = ""
        state = "site"
        if probed and url not in entered and not any(i["done"] for i in offered):
            state = "redirect" if leads else "unchecked" if live is None and guessed else "down" if live is False else "site"
        sites.append({"url": url, "state": state, "to": to, "status": svc.probe_status if live else None,
                      "answered": live, "about": " · ".join(x for x in ((svc.probe_title, svc.probe_tech) if live else ()) if x),
                      "waf": wafs.get(url, ""), "done": done, "tools": len(offered), "rate": _unrated(found[url]),
                      "host": host_of(url)})
    # A redirect is only worth hiding if where it leads is in the main list
    main = {s["url"] for s in sites if s["state"] == "site"}
    for s in sites:
        if s["state"] == "redirect" and not any(_beneath(s["to"], u) for u in main):
            s["state"] = "site"
    main_sites = [s for s in sites if s["state"] == "site"]
    apart, left = [], []
    for state, one, several, short in APART:
        group = [s for s in sites if s["state"] == state]
        if group:
            apart.append((one if len(group) == 1 else several, group))
            left.append(f"{len(group)} {short}")
    return {"main": main_sites, "apart": apart, "probed": probed, "guessed": guessed,
            "runs_done": sum(s["done"] for s in main_sites), "runs_total": sum(s["tools"] for s in main_sites),
            "data": {"sites": [s["url"] for s in main_sites], "others": [s["url"] for s in sites if s["state"] != "site"],
                     "left": ", ".join(left), "tools": tools}}
