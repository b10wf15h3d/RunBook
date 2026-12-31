"""RunBook web portal: routes and pages."""
from __future__ import annotations

import asyncio
import hashlib
import json
import mimetypes
import re
import secrets
import shutil
import sqlite3
from contextlib import asynccontextmanager
from datetime import date, datetime
from pathlib import Path

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, Response, JSONResponse, PlainTextResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.exception_handlers import http_exception_handler, request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as AnyHTTPException
from sqlmodel import Session, col, func, or_, select

from app.config import BASE_DIR, settings
from urllib.parse import quote, urlencode

from app.core import (web_url_choices, ENGAGEMENT_TYPES, GROUP_LABELS, GROUPS_FOR_TYPE, SWEEP_TARGET, cms_notes, command_text, create_job,
                      needs_confirmation,
                      delete_engagement, engagement_folder, engagement_type, has_url_entries, has_web_services, no_targets_message,
                      in_subset, panel_subsets, prepare, run_all_label, scope_domains, scope_entries, service_notes, target_choices)
from app.db import (CONCURRENCY_KEY, MAX_CONCURRENCY, TIME_LIMIT_KEY, TIME_LIMITS, clamp_concurrency, get_session, init_db,
                    load_runtime_settings, log_activity, session_scope, set_app_setting)
from app.jobs import ACTIVE, runner
from app.models import Activity, AuthProfile, Engagement, Finding, Job, ScopeEntry, Service
from app.registry import all_modules, get_module, load_errors, load_modules
from app.scope import ScopeError, check_target, engagement_status, expand_range, in_scope, is_wide, normalise
from app import auth, backup, export, instance, toolcheck
from app.sites import left_out
from app.sections import (infra_services_found, infra_sections, job_result, needs_check, plain_section, run_key,
                          sidebar, web_sections)
from app.views import (SEVERITIES, engagement_rows, findings_view, map_view, run_again_link, screenshots_view,
                       services_view, tab_counts)

APP_DIR = Path(__file__).resolve().parent
TRIAGE = {"new": "New", "confirmed": "Confirmed", "false_positive": "False positive",
          "needs_manual": "Needs manual check"}
RETEST = export.RETEST
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unrated": 4, "info": 5}


@asynccontextmanager
async def lifespan(_: FastAPI):
    taken = instance.acquire()    # first: a second RunBook must not get as far as runner.start()
    try:
        init_db()
        load_runtime_settings()   # apply UI-set overrides (e.g. concurrency) on top of config.toml
        load_modules()
        settings.results_dir.mkdir(parents=True, exist_ok=True)
        runner.start()
        try:
            yield
        finally:
            runner.shutdown()   # stop the running tool so a scan doesn't outlive the portal
    finally:
        if taken:
            instance.release()


app = FastAPI(title="RunBook", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=APP_DIR / "static"), name="static")
templates = Jinja2Templates(directory=APP_DIR / "templates")
_asset_versions: dict[str, tuple[float, str]] = {}


def asset(name: str) -> str:
    """A static file's address with a version from its content, e.g. /static/style.css?v=3f2a9c1b.
    When RunBook is updated the address changes, so browsers load the new file instead of a cached one."""
    path = APP_DIR / "static" / name
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return f"/static/{name}"
    cached = _asset_versions.get(name)
    if not cached or cached[0] != mtime:
        cached = (mtime, hashlib.sha256(path.read_bytes()).hexdigest()[:10])
        _asset_versions[name] = cached
    return f"/static/{name}?v={cached[1]}"


def filesize(size: int | float) -> str:
    """1.4 GB, 11 MB, 512 KB: sizes for the Backups page."""
    for unit in ("bytes", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit in ("bytes", "KB", "MB") or size >= 10 else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


templates.env.filters["filesize"] = filesize
templates.env.globals.update(TRIAGE=TRIAGE, RETEST=RETEST, job_result=job_result, SEVERITIES=SEVERITIES, engagement_status=engagement_status, ENGAGEMENT_TYPES=ENGAGEMENT_TYPES,
                             engagement_type=engagement_type, asset=asset)


def _backup_overdue() -> bool:
    """Whether the top-bar settings cog should show its overdue-backup dot. Cheap, and safe to call
    on any page: a failure here must never break page rendering."""
    try:
        with session_scope() as session:
            return backup.staleness(session) is not None
    except Exception:
        return False


def page(request: Request, name: str, **context):
    context.setdefault("backup_stale", _backup_overdue())
    context.setdefault("held_jobs", len(runner.held_jobs()))
    return templates.TemplateResponse(request, name, context)


def get_engagement(session: Session, engagement_id: int) -> Engagement:
    engagement = session.get(Engagement, engagement_id)
    if not engagement:
        raise HTTPException(404, "Engagement not found")
    return engagement


def all_engagements(session: Session) -> list[Engagement]:
    return list(session.exec(select(Engagement).order_by(col(Engagement.start_date).desc())))


def _wants_page(request: Request) -> bool:
    """Whether a browser is opening an address, rather than RunBook's own scripts or curl asking for data."""
    return "text/html" in request.headers.get("accept", "")


@app.exception_handler(AnyHTTPException)
async def http_error(request: Request, exc: AnyHTTPException):
    """A page that doesn't exist, or no longer does, says so with a way back. Scripts still get JSON."""
    if exc.status_code == 404 and _wants_page(request):
        what = exc.detail if exc.detail and exc.detail != "Not Found" else "Page not found"
        response = page(request, "not_found.html", what=what)
        response.status_code = 404
        return response
    return await http_exception_handler(request, exc)


@app.exception_handler(RequestValidationError)
async def invalid_address(request: Request, exc: RequestValidationError):
    """An address that can't exist, such as /engagements/abc, is not found either."""
    if request.method == "GET" and _wants_page(request):
        return await http_error(request, AnyHTTPException(404))
    return await request_validation_exception_handler(request, exc)


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return Response(status_code=204)


# --- engagements ---------------------------------------------------------------

@app.get("/")
def index(request: Request, session: Session = Depends(get_session)):
    engagements = all_engagements(session)
    error_id = request.query_params.get("engagement", "")
    error_engagement = next((e for e in engagements if str(e.id) == error_id), None)
    return page(request, "index.html", engagements=engagements, rows=engagement_rows(session, engagements),
                evidence_roots={e.id: engagement_folder(e) for e in engagements},
                deleted=request.query_params.get("deleted", ""),
                evidence=request.query_params.get("evidence", ""),
                delete_error=request.query_params.get("delete_error", ""), error_engagement=error_engagement)


def _form_values(engagement: Engagement | None, entries: list[ScopeEntry]) -> dict:
    if engagement is None:
        today = date.today().isoformat()
        return {"name": "", "client": "", "start_date": today, "end_date": "", "notes": "",
                "proxy": "", "results_dir": "", "scope": "", "kind": "web"}
    return {
        "name": engagement.name, "client": engagement.client, "notes": engagement.notes,
        "kind": engagement_type(engagement),
        "start_date": engagement.start_date.isoformat(), "end_date": engagement.end_date.isoformat(),
        "proxy": engagement.proxy, "results_dir": engagement.results_dir,
        "scope": "\n".join(e.value for e in entries),
    }


@app.get("/engagements/new")
def new_engagement(request: Request):
    return page(request, "engagement_form.html", engagement=None, values=_form_values(None, []), errors=[])


def _edit_page(request: Request, session: Session, engagement: Engagement, values: dict, errors: list[str]):
    """The Edit page: the engagement's details, and Delete engagement below them."""
    jobs = session.exec(select(func.count(Job.id)).where(Job.engagement_id == engagement.id)).one()
    return page(request, "engagement_form.html", engagement=engagement, engagements=all_engagements(session), tab="edit",
                counts=tab_counts(session, engagement.id), values=values, errors=errors, job_count=jobs, evidence_root=engagement_folder(engagement),
                delete_error=request.query_params.get("delete_error", ""))


@app.get("/engagements/{engagement_id}/edit")
def edit_engagement(engagement_id: int, request: Request, session: Session = Depends(get_session)):
    engagement = get_engagement(session, engagement_id)
    return _edit_page(request, session, engagement, _form_values(engagement, scope_entries(session, engagement_id)), [])


def _parse_scope(text: str, errors: list[str]) -> list[str]:
    result = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            covered = expand_range(line)      # 203.0.113.10-20 becomes the networks that cover exactly it
            result += [str(normalise(part)) for part in ([line] if covered is None else covered)]
        except ScopeError as exc:
            errors.append(f"{line}: {exc}")
    return result


def _validate_results_dir(results_dir: str, errors: list[str]) -> None:
    """A per-engagement results folder must be an absolute path outside RunBook's own directory.
    A relative path (or one inside the checkout) would write client evidence into the Git working
    tree, where .gitignore only covers the default results/, logs/ and backups/ folders."""
    rd = results_dir.strip()
    if not rd:
        return   # empty means the default per-engagement folder under the configured results_dir
    path = Path(rd).expanduser()
    if not path.is_absolute():
        errors.append("The results folder must be an absolute path (for example "
                      "/home/you/engagements/acme), so client evidence isn't written inside RunBook's "
                      "own folder, where .gitignore wouldn't cover it.")
        return
    try:
        resolved = path.resolve()
        inside_app = resolved == BASE_DIR.resolve() or BASE_DIR.resolve() in resolved.parents
        under_default = resolved == settings.results_dir.resolve() \
            or settings.results_dir.resolve() in resolved.parents
    except (OSError, ValueError):
        return
    if inside_app and not under_default:
        errors.append("Choose a results folder outside RunBook's own directory, so client evidence "
                      "isn't written into the Git checkout. Leave it blank to use the default results "
                      "folder.")


def _validate_proxy(proxy: str, errors: list[str]) -> str:
    proxy = proxy.strip()
    if not proxy:
        return ""
    try:
        target = normalise(proxy)
    except ScopeError as exc:
        errors.append(f"Proxy: {exc}")
        return proxy
    if target.kind != "url" or target.scheme != "http" or not target.port or target.path:
        errors.append("Proxy must look like http://127.0.0.1:8080")
    return proxy.rstrip("/")


@app.post("/engagements")
@app.post("/engagements/{engagement_id}")
def save_engagement(request: Request, engagement_id: int | None = None,
                    name: str = Form(""), client: str = Form(""), start_date: str = Form(""),
                    end_date: str = Form(""), notes: str = Form(""), proxy: str = Form(""),
                    results_dir: str = Form(""), scope: str = Form(""),
                    kind: str = Form(""), wide_ok: str = Form(""), session: Session = Depends(get_session)):
    engagement = get_engagement(session, engagement_id) if engagement_id else None
    values = {"name": name, "client": client, "start_date": start_date, "end_date": end_date, "notes": notes,
              "proxy": proxy, "results_dir": results_dir, "scope": scope, "kind": kind}
    errors: list[str] = []
    if not name.strip():
        errors.append("Name is required")
    if kind not in ENGAGEMENT_TYPES:
        errors.append("Choose the engagement type: Web application or External infrastructure")
    try:
        start, end = date.fromisoformat(start_date), date.fromisoformat(end_date)
        if end < start:
            errors.append("End date is before the start date")
    except ValueError:
        errors.append("Enter valid start and end dates")
        start = end = date.today()
    proxy = _validate_proxy(proxy, errors)
    _validate_results_dir(results_dir, errors)
    targets = _parse_scope(scope, errors)
    seen = set()
    for value in targets:
        if value in seen:
            errors.append(f"{value} is listed more than once")
        seen.add(value)
    # A very large network is more often a slip than a scope, so a new one has to be confirmed.
    saved = {e.value for e in scope_entries(session, engagement.id)} if engagement else set()
    values["wide"] = [v for v in targets if v not in saved and is_wide(normalise(v))]
    if values["wide"] and wide_ok != ",".join(values["wide"]):
        errors.append(f"{', '.join(values['wide'])}: that's a very large network. Check it, then tick the box to "
                      "confirm it's all in scope")
    if errors:
        if engagement:
            return _edit_page(request, session, engagement, values, errors)
        return page(request, "engagement_form.html", engagement=None, values=values, errors=errors)

    created = engagement is None
    old_kind = None if created else engagement_type(engagement)
    engagement = engagement or Engagement(name=name, start_date=start, end_date=end)
    engagement.kind = kind
    engagement.name, engagement.client, engagement.notes = name.strip(), client.strip(), notes.strip()
    engagement.start_date, engagement.end_date = start, end
    engagement.proxy, engagement.results_dir = proxy, results_dir.strip()
    session.add(engagement)
    session.commit()
    session.refresh(engagement)

    old = {e.value for e in scope_entries(session, engagement.id)}
    new = set(targets)
    if old != new:
        for entry in scope_entries(session, engagement.id):
            session.delete(entry)
        for value in targets:
            session.add(ScopeEntry(engagement_id=engagement.id, value=value))
        session.commit()
        for svc in session.exec(select(Service).where(Service.engagement_id == engagement.id)):
            try:
                svc.in_scope = bool(svc.url) and in_scope(scope_entries(session, engagement.id), normalise(svc.url))
            except ScopeError:      # found by an older RunBook, at an address that's no longer accepted
                svc.in_scope = False
            session.add(svc)
        session.commit()
        added = sorted(new - old)
        removed = sorted(old - new)
        log_activity(session, engagement.id, "scope changed",
                     f"Added: {', '.join(added) or 'none'}. Removed: {', '.join(removed) or 'none'}.")
    if old_kind and old_kind != kind:
        log_activity(session, engagement.id, "engagement type changed",
                     f"{ENGAGEMENT_TYPES[old_kind]} to {ENGAGEMENT_TYPES[kind]}. Jobs, findings and discovered "
                     "services are kept; only the module panels offered change.")
    log_activity(session, engagement.id, "engagement created" if created else "engagement updated",
                 f"{engagement.name} ({ENGAGEMENT_TYPES[kind]}, {engagement.start_date} to {engagement.end_date})")
    if not created:
        runner.enforce_scope(engagement.id)     # stop anything this change no longer allows
    return RedirectResponse(f"/engagements/{engagement.id}", status_code=303)


@app.get("/engagements/{engagement_id}")
def engagement_page(engagement_id: int, request: Request, session: Session = Depends(get_session)):
    engagement = get_engagement(session, engagement_id)
    auth.clear_ended(session, engagement)
    entries = scope_entries(session, engagement_id)
    kind = engagement_type(engagement)
    web_found, web_in_scope = has_web_services(session, engagement_id)
    groups = []
    for group_id in GROUPS_FOR_TYPE[kind]:
        group = {"id": group_id, "label": GROUP_LABELS[group_id], "panels": [], "placeholder": "",
                 "plain": {"progress": (0, 0), "badge": ("", "")}}
        groups.append(group)
        modules = [(m, panel_subsets(engagement, m)[group_id]) for m in all_modules()
                   if group_id in panel_subsets(engagement, m)]
        if not modules:
            group["placeholder"] = "No modules in this group yet."
            continue
        if group_id == "web" and kind == "infra" and not web_in_scope and not has_url_entries(session, engagement_id):
            # Web tools on an infrastructure test only get services Nmap or httpx actually found.
            group["placeholder"] = ("Nmap found web services, but none of them are in scope." if web_found else
                                    "Run Nmap first. Web tools appear here once web services are found.")
            continue
        if group_id == "infra" and kind == "infra" and not infra_services_found(session, engagement):
            # Like the Web group: tools that test services Nmap finds wait for Nmap. Tools that take the
            # scope's own hosts or domains (Mail DNS records) are still shown.
            group["placeholder"] = ("Nmap found services, but none of them are in scope."
                                    if infra_services_found(session, engagement, in_scope_only=False) else
                                    "Run Nmap first. Infrastructure tools appear here once non-web services are found.")
            modules = [(m, subset) for m, subset in modules if m.target_type != "service" and subset != "services"]
        apart = left_out(session, engagement) if group_id == "web" else {}
        for module, subset in modules:
            group["panels"].append(_panel(session, engagement, module, subset, apart))
        if group_id == "infra" and kind == "infra" and not group["placeholder"]:
            # Infrastructure engagements: one section per kind of service the tools test
            group["sections"] = infra_sections(session, engagement, group["panels"])
        elif group_id == "web":
            # One section per kind of test, with progress
            group["web_sections"] = web_sections(session, engagement, group["panels"])
        else:
            group["plain"] = plain_section(session, engagement, group["panels"])

    statuses = list(session.exec(select(Job.module, Job.status).where(Job.engagement_id == engagement_id)))
    return page(request, "engagement.html", engagement=engagement, engagements=all_engagements(session),
                entries=entries, groups=groups, nav=sidebar(groups),
                nmap_done=("nmap", "finished") in statuses, load_errors=load_errors, today=date.today(),
                target_notes=service_notes(session, engagement_id), tab="run",
                counts=tab_counts(session, engagement_id),
                auth_profiles=_auth_rows(session, engagement), auth_urls=web_url_choices(session, engagement),
                AUTH=auth)


def _auth_rows(session: Session, engagement: Engagement) -> list[dict]:
    """The Authentication card's profiles, with masked values and how many jobs used each."""
    used: dict[int, int] = {}
    for pid in session.exec(select(Job.auth_profile_id).where(Job.engagement_id == engagement.id,
                                                              Job.auth_profile_id != None)):  # noqa: E711
        used[pid] = used.get(pid, 0) + 1
    rows = []
    for p in auth.profiles(session, engagement.id):
        rows.append({"p": p, "masked": auth.masked(p), "jobs": used.get(p.id, 0),
                     "excludes": auth.exclude_list(p), "unusable": auth.unusable(p, engagement)})
    return rows


def _profile_from_form(session: Session, engagement: Engagement, form, existing: AuthProfile | None) -> AuthProfile:
    """Validate the profile form. Raises ValueError with a message (never containing a header value)."""
    get = lambda key: str(form.get(key, "") or "").strip()   # noqa: E731
    name = get("name")
    if not auth.NAME_RE.match(name):
        raise ValueError("Name: up to 40 letters, digits, spaces, dots, dashes or underscores, starting with a "
                         "letter or digit")
    for other in auth.profiles(session, engagement.id):
        if other.name.lower() == name.lower() and (not existing or other.id != existing.id):
            raise ValueError(f"There's already a profile called {other.name}")
    applies_to = get("applies_to")
    urls = web_url_choices(session, engagement)
    try:
        applies_to = str(normalise(applies_to)) if applies_to else ""
    except ScopeError:
        applies_to = ""
    if applies_to not in urls:
        raise ValueError("Applies to: choose one of the in-scope web targets")
    mode = get("mode")
    if mode not in auth.MODES:
        raise ValueError("Choose how the session is kept")
    if mode == "burp" and not engagement.proxy:
        raise ValueError("Burp keeps the session needs the engagement's proxy. Set it under Edit engagement first.")
    headers = str(form.get("headers", "") or "")
    if mode == "headers":
        if not headers.strip() and existing and existing.mode == "headers" and existing.headers and not existing.cleared:
            headers = existing.headers            # left blank: keep the saved values
        auth.parse_headers(headers)              # raises ValueError naming the bad line
        if not auth.parse_headers(headers):
            raise ValueError("Add at least one header, e.g. Cookie: session=…")
    else:
        headers = ""
    check_url = get("check_url")
    if check_url:
        if not auth.covers(applies_to, check_url):
            raise ValueError(f"Logged-in check: the URL must be {applies_to} or a page beneath it")
        check_url = str(normalise(check_url))
    check_kind = get("check_kind") or "contains"
    if check_kind not in auth.CHECK_KINDS:
        raise ValueError("Choose how to tell the session is logged in")
    check_text = get("check_text")
    if check_url and check_kind == "contains" and not check_text:
        raise ValueError("Logged-in check: enter text the page contains when logged in, e.g. Sign out")
    try:
        interval = int(get("interval") or 5)
    except ValueError:
        interval = -1
    if interval not in auth.INTERVALS:
        raise ValueError("Choose how often to check during jobs")
    on_expiry = get("on_expiry") or "mark"
    if on_expiry not in auth.ON_EXPIRY:
        raise ValueError("Choose what happens if the session dies during a job")
    excludes = []
    for line in str(form.get("exclude_paths", "") or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if not line.startswith("/") or any(c.isspace() for c in line) or "?" in line or "#" in line:
            raise ValueError(f"Never request: '{line}' must be a path starting with /, such as /logout")
        excludes.append(line)
    profile = existing or AuthProfile(engagement_id=engagement.id, name=name, applies_to=applies_to)
    changed_values = mode == "headers" and headers != profile.headers
    profile.name, profile.applies_to, profile.mode, profile.headers = name, applies_to, mode, headers
    profile.check_url, profile.check_kind, profile.check_text = check_url, check_kind, check_text
    profile.interval, profile.on_expiry, profile.exclude_paths = interval, on_expiry, "\n".join(excludes)
    profile.clear_on_end = form.get("clear_on_end") in ("1", "on", "true")
    if changed_values or not existing:
        profile.cleared, profile.status, profile.status_detail, profile.checked_at = False, "unchecked", "", None
    return profile


def _profile_summary(p: AuthProfile) -> str:
    """For the activity log: what the profile is, never its values."""
    how = ("Burp keeps the session" if p.mode == "burp"
           else "headers " + ", ".join(n for n, _ in auth.parse_headers(p.headers)))
    return (f"{p.name} for {p.applies_to}: {how}" + (f"; check {p.check_url}" if p.check_url else "; no session check")
            + (f"; never requests {', '.join(auth.exclude_list(p))}" if p.exclude_paths else ""))


@app.post("/engagements/{engagement_id}/auth")
@app.post("/engagements/{engagement_id}/auth/{profile_id}")
async def save_auth_profile(engagement_id: int, request: Request, profile_id: int | None = None):
    form = await request.form()
    with session_scope() as session:
        engagement = get_engagement(session, engagement_id)
        existing = session.get(AuthProfile, profile_id) if profile_id else None
        if profile_id and (not existing or existing.engagement_id != engagement_id):
            raise HTTPException(404, "Profile not found")
        try:
            profile = _profile_from_form(session, engagement, form, existing)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        session.add(profile)
        session.commit()
        session.refresh(profile)
        log_activity(session, engagement_id, "auth profile updated" if existing else "auth profile added",
                     _profile_summary(profile))
        # Check the session straight away, so the list shows whether the values work.
        checked = auth.check_profile(session, engagement, profile) if profile.check_url else {}
        return {"id": profile.id, "status": checked.get("status", profile.status)}


@app.post("/engagements/{engagement_id}/auth-test")
async def test_auth_profile(engagement_id: int, request: Request):
    """"Check session" in the form, before saving: checks the values as typed (or the saved ones)."""
    form = await request.form()
    with session_scope() as session:
        engagement = get_engagement(session, engagement_id)
        pid = str(form.get("profile_id", "") or "")
        existing = session.get(AuthProfile, int(pid)) if pid.isdigit() else None
        if existing and existing.engagement_id != engagement_id:
            existing = None
        try:
            profile = _profile_from_form(session, engagement, form, None if not existing else
                                         AuthProfile(**existing.model_dump(exclude={"id"})))
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        if not profile.check_url:
            return JSONResponse({"error": "Enter a logged-in check URL to test the session"}, status_code=400)
        reason = auth.check_refused(session, engagement, profile)
        if reason:
            return JSONResponse({"error": f"Not checked, and nothing was sent. {reason}"}, status_code=400)
        result = auth.run_check(profile, engagement.proxy)
        data = {"ok": result.ok, "text": f"GET {profile.check_url} → {result.text}", "at": f"{result.at:%H:%M:%S}"}
        if profile.mode == "headers" and result.ok:
            bare = auth.run_check(profile, engagement.proxy, with_headers=False)
            data["without"], data["needs_headers"] = bare.text, bare.ok is False
        data["via"] = engagement.proxy or ""
        return data


@app.post("/engagements/{engagement_id}/auth/{profile_id}/check")
def check_auth_profile(engagement_id: int, profile_id: int, session: Session = Depends(get_session)):
    engagement = get_engagement(session, engagement_id)
    profile = session.get(AuthProfile, profile_id)
    if not profile or profile.engagement_id != engagement_id:
        raise HTTPException(404, "Profile not found")
    return auth.check_profile(session, engagement, profile, compare=True)


@app.post("/engagements/{engagement_id}/auth/{profile_id}/delete")
def delete_auth_profile(engagement_id: int, profile_id: int, session: Session = Depends(get_session)):
    profile = session.get(AuthProfile, profile_id)
    if not profile or profile.engagement_id != engagement_id:
        raise HTTPException(404, "Profile not found")
    name = profile.name
    session.delete(profile)
    session.commit()
    log_activity(session, engagement_id, "auth profile deleted",
                 f"{name}: deleted; queued jobs that use it are refused when they're due to start")
    return {"deleted": name}


@app.get("/engagements/{engagement_id}/jobs")
def jobs_page(engagement_id: int, request: Request, session: Session = Depends(get_session)):
    """The Jobs tab: the running job's output, the queue, and the jobs that have ended."""
    engagement = get_engagement(session, engagement_id)
    all_jobs = list(session.exec(select(Job).where(Job.engagement_id == engagement_id).order_by(col(Job.id).desc())))
    ended = [j for j in all_jobs if j.status not in ACTIVE]
    jobs_status = request.query_params.get("jobs", "")
    if jobs_status not in ("check", "failed", "finished", "stopped"):
        jobs_status = ""
    check = needs_check(ended)
    jobs = check if jobs_status == "check" else [j for j in ended if not jobs_status or j.status == jobs_status]
    show_all = request.query_params.get("all_jobs") == "1"
    return page(request, "jobs.html", engagement=engagement, engagements=all_engagements(session), tab="jobs",
                counts=tab_counts(session, engagement_id), jobs=jobs if show_all else jobs[:10],
                jobs_matching=len(jobs), jobs_total=len(ended), jobs_status=jobs_status, show_all=show_all,
                failed_jobs=sum(1 for j in ended if j.status == "failed"), check_jobs=check,
                running=[j for j in all_jobs if j.status == "running"],
                max_concurrent=settings.max_concurrent_jobs, conc_options=concurrency_options(),
                queued=[j for j in reversed(all_jobs) if j.status == "queued"], run_again=run_again_link,
                modules={m.id: m for m in all_modules()})


@app.post("/engagements/{engagement_id}/jobs/run-check-again")
def run_check_again(engagement_id: int, ids: str = Form("")):
    """Queue the listed "Needs check" jobs again, each with its own target and options. Every one goes through
    the same checks as pressing Run. Ones that have to be started by hand are reported, not guessed at."""
    if runner.paused:
        return JSONResponse({"error": "A backup is being restored. Try again when it has finished."}, status_code=409)
    wanted = {int(i) for i in ids.split() if i.isdigit()}
    queued, skipped = [], []
    with session_scope() as session:
        engagement = get_engagement(session, engagement_id)
        jobs = list(session.exec(select(Job).where(Job.engagement_id == engagement_id)))
        waiting = {run_key(j) for j in jobs if j.status in ACTIVE}
        for job in sorted(needs_check([j for j in jobs if j.status not in ACTIVE]), key=lambda j: j.id):
            if job.id not in wanted:
                continue
            module = get_module(job.module)
            name = f"#{job.id} {module.name if module else job.module} on {job.target}"
            if run_key(job) in waiting:
                skipped.append(f"{name}: already queued or running")
            elif module is None:
                skipped.append(f"{name}: the tool is no longer available")
            elif job.auth_name:
                skipped.append(f"{name}: it used a login, so choose the profile on the Run tab")
            elif module.confirmation(json.loads(job.options or "{}")):
                skipped.append(f"{name}: it asks you to confirm, so run it from the Run tab")
            else:
                try:
                    queued.append(create_job(session, engagement, module, job.target,
                                             json.loads(job.options or "{}")).id)
                    waiting.add(run_key(job))      # two partial sweeps are one sweep now
                except ValueError as exc:
                    skipped.append(f"{name}: {exc}")
        if queued:
            log_activity(session, engagement_id, "run again",
                         f"{len(queued)} job(s) that needed checking queued again (jobs #{queued[0]} to #{queued[-1]})")
    for job_id in queued:
        runner.enqueue(job_id)
    return {"job_ids": queued, "count": len(queued), "skipped": skipped}


@app.get("/engagements/{engagement_id}/services")
def services_page(engagement_id: int, request: Request, session: Session = Depends(get_session)):
    engagement = get_engagement(session, engagement_id)
    return page(request, "services.html", engagement=engagement, engagements=all_engagements(session), tab="services",
                counts=tab_counts(session, engagement_id), target_notes=service_notes(session, engagement_id),
                **services_view(session, engagement, dict(request.query_params)))


@app.get("/engagements/{engagement_id}/map")
def map_page(engagement_id: int, request: Request, session: Session = Depends(get_session)):
    engagement = get_engagement(session, engagement_id)
    return page(request, "map.html", engagement=engagement, engagements=all_engagements(session), tab="map",
                counts=tab_counts(session, engagement_id), map_data=map_view(session, engagement))


@app.get("/engagements/{engagement_id}/map.json")
def map_data(engagement_id: int, session: Session = Depends(get_session)):
    """What the Map tab draws; fetched again when a job finishes."""
    return map_view(session, get_engagement(session, engagement_id))


@app.get("/engagements/{engagement_id}/findings")
def findings_page(engagement_id: int, request: Request, session: Session = Depends(get_session)):
    engagement = get_engagement(session, engagement_id)
    return page(request, "findings.html", engagement=engagement, engagements=all_engagements(session), tab="findings",
                counts=tab_counts(session, engagement_id), modules={m.id: m for m in all_modules()},
                **findings_view(session, engagement, dict(request.query_params)))


@app.get("/engagements/{engagement_id}/findings/matching")
def findings_matching(engagement_id: int, request: Request, session: Session = Depends(get_session)):
    """Every finding that the Findings page's filters match, on every page, for "Select all". The page then
    sends exactly these ids back, so what's changed is what was counted and confirmed."""
    view = findings_view(session, get_engagement(session, engagement_id), dict(request.query_params))
    return {"ids": view["matching_ids"], "issues": view["shown"]}


@app.get("/engagements/{engagement_id}/findings/counts")
def findings_counts(engagement_id: int, request: Request, session: Session = Depends(get_session)):
    """The Findings page's counts with the same filters, fetched after a change so the page doesn't have to be."""
    view = findings_view(session, get_engagement(session, engagement_id), dict(request.query_params))
    return {"chips": {c["severity"]: c["count"] for c in view["chips"]},
            "groups": {g["name"]: g["counts"] for g in view["groups"]}}


@app.get("/engagements/{engagement_id}/screenshots")
def screenshots_page(engagement_id: int, request: Request, session: Session = Depends(get_session)):
    engagement = get_engagement(session, engagement_id)
    return page(request, "screenshots.html", engagement=engagement, engagements=all_engagements(session),
                tab="screenshots", counts=tab_counts(session, engagement_id),
                **screenshots_view(session, engagement))


def _panel(session: Session, engagement: Engagement, module, subset: str = "", apart: dict[str, str] | None = None) -> dict:
    """apart: {web target: why it's left out of "Run on all"} (app/sites.py). Those come last in the menu."""
    targets = in_subset(target_choices(session, engagement, module), subset)
    left = {t: apart[t] for t in targets if t in (apart or {})}
    available = [t for t in targets if t not in left]
    targets = available + list(left)
    label = run_all_label(engagement, module, subset)
    panel = {"module": module, "targets": targets, "error": "", "prepared": None, "options": [], "subset": subset,
             "available": available, "left_out": left,
             "key": module.id + (f":{subset}" if subset else ""), "cms_notes": cms_notes(session, engagement, module),
             "labels": ({SWEEP_TARGET: f"All {len(targets) - 1} discovered {module.service_label} services"}
                        if module.sweep and targets else {}),
             "run_all": "" if not label or len(available) < 2 else
                        f"Run on all {len(available)} web targets" if label == "web" else
                        f"Run on all {len(available)} hosts and networks in scope" if module.target_type == "host" else
                        f"Run on all {len(targets)} discovered {label} services"}
    try:
        if targets:
            prepared = prepare(session, engagement, module, targets[0], {}, use_defaults=True, for_display=True)
            panel["prepared"] = prepared
            panel["command"] = command_text(prepared.command)
            panel["options"] = module.options_for(scope_domains(session, engagement.id))
        else:
            panel["error"] = no_targets_message(engagement, module, session, subset)
    except ValueError as exc:
        panel["error"] = str(exc)
    return panel


@app.post("/engagements/{engagement_id}/delete")
def delete_engagement_route(engagement_id: int, confirm_name: str = Form(""), delete_evidence: str = Form(""),
                            return_to: str = Form(""), session: Session = Depends(get_session)):
    engagement = get_engagement(session, engagement_id)

    def back(error: str) -> RedirectResponse:
        # Return to wherever the delete was started: the engagements list or the Edit page.
        if return_to == "index":
            return RedirectResponse(f"/?delete_error={error}&engagement={engagement_id}", status_code=303)
        return RedirectResponse(f"/engagements/{engagement_id}/edit?delete_error={error}#delete", status_code=303)

    if confirm_name.strip() != engagement.name:
        return back("name")
    name, client = engagement.name, engagement.client
    job_ids = [j.id for j in session.exec(select(Job).where(Job.engagement_id == engagement_id))]
    try:
        result = delete_engagement(session, engagement, delete_evidence == "1")
    except ValueError:
        return back("active")
    runner.forget(job_ids)
    if delete_evidence == "1":
        evidence = f"{result.folders_deleted} job evidence folder(s) deleted"
    else:
        evidence = f"evidence kept in {result.evidence_root}"
    log_activity(session, None, "engagement deleted",
                 f"{name}{' (' + client + ')' if client else ''}: {result.jobs} job(s) and "
                 f"{result.findings} finding(s) removed; {evidence}")
    kept = "deleted" if delete_evidence == "1" else str(result.evidence_root)
    return RedirectResponse(f"/?deleted={quote(name)}&evidence={quote(kept)}", status_code=303)


@app.post("/engagements/{engagement_id}/check")
def check_scope(engagement_id: int, target: str = Form(""), session: Session = Depends(get_session)):
    engagement = get_engagement(session, engagement_id)
    result = check_target(engagement, scope_entries(session, engagement_id), target)
    return {"allowed": result.allowed, "reason": result.reason, "target": result.target}


ACTIVITY_SHOWN = 1000


def _activity(session: Session, request: Request, engagement_id: int | None) -> dict:
    """The log entries to show, newest first, with what was searched for and how many were left out."""
    query = (request.query_params.get("q") or "").strip()
    action = request.query_params.get("action", "")
    mine = Activity.engagement_id == engagement_id
    chosen = [mine]
    if action:
        chosen.append(Activity.action == action)
    for word in query.split():
        chosen.append(or_(col(Activity.detail).icontains(word, autoescape=True),
                          col(Activity.action).icontains(word, autoescape=True)))
    matching = session.exec(select(func.count(Activity.id)).where(*chosen)).one()
    rows = select(Activity).where(*chosen).order_by(col(Activity.id).desc())
    if request.query_params.get("all") != "1":
        rows = rows.limit(ACTIVITY_SHOWN)
    return {"rows": list(session.exec(rows)), "matching": matching, "query": query, "action": action,
            "total": session.exec(select(func.count(Activity.id)).where(mine)).one(),
            "actions": sorted(session.exec(select(Activity.action).where(mine).distinct())),
            "all_link": "?" + urlencode({k: v for k, v in (("q", query), ("action", action), ("all", "1")) if v})}


@app.get("/engagements/{engagement_id}/activity")
def activity_page(engagement_id: int, request: Request, session: Session = Depends(get_session)):
    engagement = get_engagement(session, engagement_id)
    return page(request, "activity.html", engagement=engagement, engagements=all_engagements(session), tab="activity",
                counts=tab_counts(session, engagement_id), **_activity(session, request, engagement_id))


@app.get("/activity")
def app_activity_page(request: Request, session: Session = Depends(get_session)):
    """App-wide events that don't belong to one engagement: installs, deletions, Stop everything."""
    return page(request, "activity.html", engagement=None, engagements=[], **_activity(session, request, None))


def _check_origin(request: Request) -> None:
    """Accept a request only from RunBook's own pages. RunBook has no login, so without this any web page
    open in the same browser could send a form to it through the tunnel. Browsers mark where a request
    came from with Sec-Fetch-Site, and Origin on every POST; requests without either (curl, scripts on
    this box) are allowed."""
    site = request.headers.get("sec-fetch-site")
    if site is not None and site not in ("same-origin", "none"):
        raise HTTPException(403, "Refused: this request didn't come from a RunBook page")
    origin = request.headers.get("origin")
    if origin is not None:
        host = request.headers.get("host", "")
        if origin in ("null", "") or origin.split("://", 1)[-1] != host:
            raise HTTPException(403, "Refused: this request didn't come from a RunBook page")


@app.middleware("http")
async def csrf_middleware(request: Request, call_next):
    """Check origin on every state-changing request, not just backups."""
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        try:
            _check_origin(request)
        except HTTPException as exc:
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
    return await call_next(request)


# A fresh nonce per request lets the few inline <script> blocks run while 'unsafe-inline' stays out of
# script-src, so an injected inline script (which can't know the nonce) is refused. Inline event-handler
# attributes (onclick=…) can't carry a nonce, so there are none: the templates bind with addEventListener.
CSP_TEMPLATE = "default-src 'self'; style-src 'self'; script-src 'self' 'nonce-{nonce}'"


@app.middleware("http")
async def csp_middleware(request: Request, call_next):
    """Set Content-Security-Policy on HTML responses for defence in depth. The per-request nonce is put
    on request.state before the route renders, so templates can stamp it on their inline scripts."""
    nonce = secrets.token_urlsafe(16)
    request.state.csp_nonce = nonce
    response = await call_next(request)
    ct = response.headers.get("content-type", "")
    if "text/html" in ct and "content-security-policy" not in response.headers:
        response.headers["Content-Security-Policy"] = CSP_TEMPLATE.format(nonce=nonce)
    return response


def _active_jobs(session: Session) -> list[Job]:
    return list(session.exec(select(Job).where(Job.status.in_(ACTIVE)).order_by(Job.id)))


def _backups_page(request: Request, session: Session, **extra):
    q = request.query_params
    rows = backup.list_backups()
    try:
        free = shutil.disk_usage(backup.backup_dir()).free
    except OSError:
        free = None
    return page(request, "backups.html", rows=rows, estimate=backup.estimate(session), active=_active_jobs(session),
                folder=backup.backup_dir(), keep=settings.backup_keep, pre_restore_keep=backup.PRE_RESTORE_KEEP,
                total=sum(r["size"] for r in rows), free=free, created=q.get("created", ""),
                deleted=q.get("deleted", ""), verified=q.get("verified", ""), check_error=q.get("check_error", ""),
                error=q.get("error", ""), restored=q.get("restored", ""), uploaded=q.get("uploaded", ""),
                upload_reserve=backup.UPLOAD_RESERVE, **extra)


@app.get("/backups")
def backups_page(request: Request, session: Session = Depends(get_session)):
    return _backups_page(request, session)


@app.post("/backups")
def create_backup_route(contents: str = Form("full"), include_auth: str = Form("")):
    if contents not in ("full", "database"):
        raise HTTPException(400, "Unknown backup contents")
    try:
        made = backup.create_backup("manual", include_evidence=contents == "full", include_auth=include_auth == "1")
    except (backup.BackupError, OSError, sqlite3.Error) as exc:
        return RedirectResponse(f"/backups?error={quote(f'The backup failed: {exc}')}", status_code=303)
    m = made.manifest
    c = m["counts"]
    with session_scope() as session:
        log_activity(session, None, "backup created",
                     f"{made.name}: {'database and evidence' if contents == 'full' else 'database only'}; "
                     f"{c['engagements']} engagement(s), {c['jobs']} job(s), {c['findings']} finding(s); "
                     f"{filesize(made.path.stat().st_size)}; authentication values "
                     f"{'included' if m['auth_values'] else 'left out'}"
                     + (f"; made while {len(m['active_jobs'])} job(s) were queued or running" if m["active_jobs"] else ""))
    return RedirectResponse(f"/backups?created={quote(made.name)}", status_code=303)


@app.post("/backups/upload")
async def upload_backup(request: Request):
    """Receive a backup zip from the browser as the raw request body, streamed to disk, then check it.
    It's kept only if it passes every check. Uploading never restores."""
    original = request.query_params.get("filename", "")
    try:
        length = int(request.headers["content-length"])
    except (KeyError, ValueError):
        length = None
    try:
        backup.check_upload_size(length)
    except backup.BackupError as exc:
        return JSONResponse({"error": str(exc)}, status_code=413 if length else 411)
    backup.clean_partials()
    partial = backup.new_upload_file()
    received = 0
    try:
        with partial.open("wb") as fh:
            async for chunk in request.stream():
                received += len(chunk)
                if received > length:
                    raise backup.BackupError("The upload sent more data than it said it would")
                await run_in_threadpool(fh.write, chunk)
        if received != length:
            raise backup.BackupError("The upload was cut off")
        made = await run_in_threadpool(backup.finish_upload, partial, original)
    except backup.BackupError as exc:
        partial.unlink(missing_ok=True)
        return JSONResponse({"error": f"Not kept: {exc}"}, status_code=400)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    c = made.manifest.get("counts", {})
    with session_scope() as session:
        log_activity(session, None, "backup uploaded",
                     f"{made.name} (from {original or 'an upload'}, made {made.manifest.get('created', '')[:19].replace('T', ' ')}): "
                     f"{c.get('engagements', 0)} engagement(s), {c.get('jobs', 0)} job(s), "
                     f"{c.get('findings', 0)} finding(s); {filesize(received)}; checked")
    return {"name": made.name, "redirect": f"/backups?uploaded={quote(made.name)}"}


@app.get("/backups/{name}/download")
def download_backup(name: str):
    try:
        path = backup.backup_path(name)
    except backup.BackupError as exc:
        raise HTTPException(404, str(exc))
    return FileResponse(path, media_type="application/zip", filename=path.name)


@app.post("/backups/{name}/verify")
def verify_backup_route(name: str):
    try:
        ok, reason = backup.verify_and_record(name)
    except backup.BackupError as exc:
        raise HTTPException(404, str(exc))
    if ok:
        return RedirectResponse(f"/backups?verified={quote(name)}", status_code=303)
    return RedirectResponse(f"/backups?check_error={quote(name + ': ' + reason)}", status_code=303)


@app.get("/backups/{name}/restore")
def restore_preview(name: str, request: Request, session: Session = Depends(get_session)):
    """The Backups page with the restore dialog open: what was checked and what would change."""
    try:
        plan = backup.plan_restore(name)
        plan_error = ""
    except backup.BackupError as exc:
        try:
            backup.backup_path(name)
        except backup.BackupError:
            raise HTTPException(404, str(exc))
        plan, plan_error = None, str(exc)
    return _backups_page(request, session, plan=plan, plan_name=name, plan_error=plan_error,
                         confirm_error=request.query_params.get("confirm_error", ""))


@app.post("/backups/{name}/restore")
def restore_backup_route(name: str, confirm: str = Form("")):
    if confirm.strip().lower() != "restore":
        return RedirectResponse(f"/backups/{quote(name)}/restore?confirm_error=1", status_code=303)
    try:
        backup.restore(name, runner)
    except backup.BackupError as exc:
        return RedirectResponse(f"/backups?error={quote(f'Nothing was restored. {exc}')}", status_code=303)
    return RedirectResponse(f"/backups?restored={quote(name)}", status_code=303)


@app.post("/backups/{name}/delete")
def delete_backup_route(name: str):
    try:
        backup.delete(name)
    except backup.BackupError as exc:
        raise HTTPException(404, str(exc))
    with session_scope() as session:
        log_activity(session, None, "backup deleted", name)
    return RedirectResponse(f"/backups?deleted={quote(name)}", status_code=303)


# --- modules and jobs ----------------------------------------------------------

def _option_values(request_values) -> dict[str, str]:
    return {k[4:]: v for k, v in request_values.items() if k.startswith("opt_")}


@app.get("/engagements/{engagement_id}/modules/{module_id}/preview")
def preview(engagement_id: int, module_id: str, request: Request, session: Session = Depends(get_session)):
    engagement = get_engagement(session, engagement_id)
    module = get_module(module_id)
    if not module:
        raise HTTPException(404, "Unknown module")
    params = request.query_params
    try:
        prepared = prepare(session, engagement, module, params.get("target", ""),
                           _option_values(params), use_defaults=params.get("reset") == "1", for_display=True,
                           auth=params.get("auth", ""))
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return {"command": command_text(prepared.command), "options": prepared.options,
            "confirm": module.confirmation(prepared.options),
            "auth": str(prepared.auth_profile.id) if prepared.auth_profile else "",
            "auth_choices": [{"id": str(i), "label": label} for i, label in prepared.auth_choices]
            if module.supports_auth else None,
            "warnings": prepared.warnings,
            "allowed": prepared.allowed, "reason": prepared.reason, "target": prepared.target,
            "blocked": prepared.blocked, "installed": prepared.installed}


@app.post("/engagements/{engagement_id}/modules/{module_id}/run")
async def run_module(engagement_id: int, module_id: str, request: Request):
    if runner.paused:
        return JSONResponse({"error": "A backup is being restored. Try again when it has finished."}, status_code=409)
    form = await request.form()
    with session_scope() as session:
        engagement = get_engagement(session, engagement_id)
        module = get_module(module_id)
        if not module:
            raise HTTPException(404, "Unknown module")
        submitted = _option_values(form)
        question = needs_confirmation(module, submitted, str(form.get("confirmed", "")))
        if question:
            return JSONResponse({"error": f"Not queued until you confirm. {question}"}, status_code=400)
        try:
            job = create_job(session, engagement, module, str(form.get("target", "")), submitted,
                             auth=str(form.get("auth", "") or ""))
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        expected = str(form.get("expected_command", ""))
        actual = command_text(json.loads(job.command))
        job_id = job.id
    runner.enqueue(job_id)
    return {"job_id": job_id, "command": actual, "matches_preview": expected == actual}


@app.post("/engagements/{engagement_id}/modules/{module_id}/run-all")
async def run_module_on_all(engagement_id: int, module_id: str, request: Request):
    """Queue one job per discovered service the module is offered. Every target is checked first, and
    nothing is queued unless all of them pass."""
    if runner.paused:
        return JSONResponse({"error": "A backup is being restored. Try again when it has finished."}, status_code=409)
    form = await request.form()
    with session_scope() as session:
        engagement = get_engagement(session, engagement_id)
        module = get_module(module_id)
        if not module:
            raise HTTPException(404, "Unknown module")
        subset = str(form.get("subset", ""))
        chosen = form.get("targets")      # web tools: the targets ticked in the confirmation, one per line
        if chosen is not None:
            offered = in_subset(target_choices(session, engagement, module), "web")
            targets = list(dict.fromkeys(str(chosen).split()))
            if module.target_type != "url" or not targets:
                return JSONResponse({"error": "Choose at least one target"}, status_code=400)
            gone = [t for t in targets if t not in offered]
            if gone:
                return JSONResponse({"error": f"{module.name} isn't offered {', '.join(gone)}. Reload the page and "
                                              "choose again."}, status_code=409)
        elif (subset not in panel_subsets(engagement, module).values()
              or run_all_label(engagement, module, subset) in ("", "web")):
            return JSONResponse({"error": f"{module.name} can't be run on all discovered services here"},
                                status_code=400)
        submitted = _option_values(form)
        if chosen is None:
            targets = in_subset(target_choices(session, engagement, module), subset)
        question = needs_confirmation(module, submitted, str(form.get("confirmed", "")))
        if question:
            return JSONResponse({"error": f"Nothing was queued until you confirm. {question}"}, status_code=400)
        if not targets:
            return JSONResponse({"error": no_targets_message(engagement, module, session, subset)}, status_code=400)
        expected = form.get("expected_count")
        listed = form.get("expected_targets")     # the targets the confirmation showed
        if chosen is None and ((expected is not None and str(expected) != str(len(targets))) or
                               (listed is not None and str(listed).split() != targets)):
            return JSONResponse({"error": f"The list of services changed (now {len(targets)}). Reload the page "
                                          "and check it before running on all of them."}, status_code=409)
        plans, errors = [], []
        for target in targets:
            try:
                prepared = prepare(session, engagement, module, target, submitted)
                if not prepared.allowed:
                    errors.append(f"{target}: {prepared.reason}")
                elif prepared.blocked:
                    errors.append(f"{target}: {prepared.blocked[0]}")
                elif not prepared.installed:
                    errors.append(f"{module.binary} is not installed or not on PATH")
                else:
                    plans.append(target)
            except ValueError as exc:
                errors.append(f"{target}: {exc}")
        if errors:
            return JSONResponse({"error": "Nothing was queued. " + "; ".join(dict.fromkeys(errors))}, status_code=400)
        job_ids = [create_job(session, engagement, module, target, submitted).id for target in plans]
        log_activity(session, engagement_id, "run on all",
                     f"{module.name}: {len(job_ids)} job(s) queued, one per "
                     f"{run_all_label(engagement, module, subset) or module.target_type} target (jobs #{job_ids[0]} to #{job_ids[-1]})")
    for job_id in job_ids:
        runner.enqueue(job_id)
    return {"job_ids": job_ids, "count": len(job_ids)}


@app.get("/engagements/{engagement_id}/status")
def engagement_jobs_status(engagement_id: int, session: Session = Depends(get_session)):
    active = list(session.exec(select(Job).where(Job.engagement_id == engagement_id,
                                                 col(Job.status).in_(ACTIVE)).order_by(Job.id)))
    running = [_job_summary(j) for j in active if j.status == "running"]
    latest = session.exec(select(Job).where(Job.engagement_id == engagement_id)
                          .order_by(col(Job.id).desc())).first()
    last_ended = session.exec(select(Job).where(Job.engagement_id == engagement_id, col(Job.finished_at).is_not(None))
                              .order_by(col(Job.finished_at).desc(), col(Job.id).desc())).first()
    return {
        "running": running,
        "queued": [_job_summary(j) for j in active if j.status == "queued"],
        "latest": _job_summary(latest) if latest else None,
        "last_ended": _job_summary(last_ended) if last_ended else None,
        "ended": session.exec(select(func.count(Job.id)).where(Job.engagement_id == engagement_id,
                                                              col(Job.status).not_in(ACTIVE))).one(),
        "counts": tab_counts(session, engagement_id),
    }


def _job_summary(job: Job) -> dict:
    module = get_module(job.module)
    return {"id": job.id, "module": module.name if module else job.module, "module_id": job.module,
            "target": job.target, "command": command_text(json.loads(job.command or "[]")),
            # Worked out here, because the browser's clock or time zone can differ from this machine's.
            "elapsed": int((datetime.now() - job.started_at).total_seconds()) if job.started_at else None,
            "status": job.status, "started_at": job.started_at.isoformat() if job.started_at else None,
            "summary": job.summary, "parse_status": job.parse_status,
            "result": job_result(job)}


def _option_labels(module, chosen: dict) -> list[tuple[str, str]]:
    """A job's options as its tool's panel words them. An option or choice the module no longer has (such as
    a wordlist that was removed) is shown as it was saved."""
    known = {o.name: o for o in module.options_for([])} if module else {}
    labels = []
    for name, value in chosen.items():
        option = known.get(name)
        choice = next((c.label for c in option.choices if c.value == value), value) if option else value
        labels.append((option.label if option else name, choice))
    return labels


def _took(job: Job) -> str:
    """How long a job ran, or has been running: "6m 12s"."""
    if not job.started_at:
        return ""
    seconds = max(0, int(((job.finished_at or datetime.now()) - job.started_at).total_seconds()))
    hours, minutes = seconds // 3600, seconds % 3600 // 60
    return (f"{hours}h " if hours else "") + (f"{minutes}m " if seconds >= 60 else "") + f"{seconds % 60}s"


@app.get("/jobs/{job_id}")
def job_page(job_id: int, request: Request, session: Session = Depends(get_session)):
    job = session.get(Job, job_id)
    if not job:
        raise HTTPException(404, "Job not found")
    engagement = get_engagement(session, job.engagement_id)
    files, screenshots = [], []
    if job.folder and Path(job.folder).is_dir():
        folder = Path(job.folder)
        files = sorted(p.name for p in folder.iterdir() if p.is_file())
        screenshots = sorted(p.relative_to(folder).as_posix() for p in folder.glob("*/screenshot/**/*.png"))
    findings = list(session.exec(select(Finding).where(Finding.job_id == job_id)))
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.rated_severity, 9), f.id))
    checks = []
    if job.folder and (Path(job.folder) / "session-checks.jsonl").is_file():
        for line in (Path(job.folder) / "session-checks.jsonl").read_text(encoding="utf-8").splitlines():
            try:
                checks.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return page(request, "job.html", job=job, engagement=engagement, engagements=all_engagements(session),
                tab="jobs", counts=tab_counts(session, engagement.id),
                module=get_module(job.module), command=command_text(json.loads(job.command)),
                options=_option_labels(get_module(job.module), json.loads(job.options)), took=_took(job),
                again=run_again_link(engagement, job), files=files, findings=findings, screenshots=screenshots,
                session_checks=checks)


def _job_stream_state(job_id: int) -> tuple[str, str, str]:
    """Read a job's status/summary for the live stream. Run in a worker thread (see stream_job) so the
    blocking SQLite read stays off the event loop."""
    with session_scope() as session:
        job = session.get(Job, job_id)
        if not job:
            return "missing", "", ""
        return job.status, job.summary, job.parse_status


@app.get("/jobs/{job_id}/stream")
async def stream_job(job_id: int, request: Request):
    async def events():
        index = 0
        while True:
            if await request.is_disconnected():
                return
            # runner.lines() and the job-status read are blocking (log buffer/file and SQLite). Run them in
            # a worker thread: there is one of these streams per open live log, and doing the work inline
            # would block the single event loop that serves every other request on the portal.
            new = await asyncio.to_thread(runner.lines, job_id, index)
            for line in new:
                yield f"data: {json.dumps(line)}\n\n"
            index += len(new)
            status, summary, parse_status = await asyncio.to_thread(_job_stream_state, job_id)
            if status not in ACTIVE:
                for line in await asyncio.to_thread(runner.lines, job_id, index):
                    yield f"data: {json.dumps(line)}\n\n"
                payload = json.dumps({"status": status, "summary": summary, "parse_status": parse_status})
                yield f"event: end\ndata: {payload}\n\n"
                return
            if not new:
                yield ": keep-alive\n\n"
            await asyncio.sleep(0.4)

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.post("/jobs/{job_id}/stop")
def stop_job(job_id: int):
    return {"stopped": runner.stop(job_id)}


@app.post("/jobs/{job_id}/remove")
def remove_job(job_id: int):
    """The Jobs tab's Remove: queued jobs only, so it can't stop a job that started since the page loaded."""
    if not runner.remove(job_id):
        raise HTTPException(409, "That job is no longer waiting. If it's running, use Stop.")
    return {"removed": True}


@app.post("/queue/resume")
def resume_queue(session: Session = Depends(get_session)):
    """Start the jobs that were still queued when RunBook last stopped."""
    count = runner.release_held()
    log_activity(session, None, "queue resumed", f"{count} job(s) left from before RunBook restarted")
    return {"resumed": count}


@app.post("/queue/clear")
def clear_queue(session: Session = Depends(get_session)):
    """Remove the jobs that were still queued when RunBook last stopped."""
    count = runner.clear_held()
    log_activity(session, None, "queue cleared", f"{count} job(s) left from before RunBook restarted")
    return {"cleared": count}


@app.post("/stop-all")
def stop_all():
    return {"stopped": runner.stop_all()}


# Options offered in the Jobs tab's concurrency dropdown; the current value is always included.
CONCURRENCY_CHOICES = (1, 2, 3, 4, 5, 6, 8, 10)


def concurrency_options() -> list[int]:
    return sorted({*CONCURRENCY_CHOICES, settings.max_concurrent_jobs})


@app.post("/settings/concurrency")
def set_concurrency(value: int = Form(...), session: Session = Depends(get_session)):
    """Change how many jobs run at once, live (no restart). The dispatcher reads the limit on every
    scheduling pass, so a change takes effect immediately; it's stored so it survives a restart."""
    value = clamp_concurrency(value)
    set_app_setting(session, CONCURRENCY_KEY, value)
    settings.max_concurrent_jobs = value
    runner.kick()   # if the limit went up, start more queued jobs now
    log_activity(session, None, "concurrency changed", f"Run up to {value} job(s) at once")
    return {"value": value}


@app.post("/settings/time-limit")
def set_time_limit(value: int = Form(...), session: Session = Depends(get_session)):
    """How long any job may run, in hours. 0 is no limit. Applies to jobs already running too."""
    if value not in TIME_LIMITS:
        return JSONResponse({"error": "Choose one of the listed limits"}, status_code=400)
    settings.max_job_hours = value
    set_app_setting(session, TIME_LIMIT_KEY, value)
    log_activity(session, None, "job time limit changed", f"Jobs may run for {TIME_LIMITS[value].lower()}")
    runner.kick()
    return {"value": value}


# For files from a job's folder: opened on their own (an SVG, say) they can't run anything or reach RunBook,
# and the browser doesn't guess a different type for them.
EVIDENCE_HEADERS = {"Content-Security-Policy": "sandbox; default-src 'none'; img-src 'self'; style-src 'unsafe-inline'",
                    "X-Content-Type-Options": "nosniff"}


@app.get("/jobs/{job_id}/files/{name:path}")
def job_file(job_id: int, name: str, session: Session = Depends(get_session)):
    """A file from the job's evidence folder, including its subfolders (e.g. httpx's screenshots)."""
    job = session.get(Job, job_id)
    if not job or not job.folder:
        raise HTTPException(404, "Job not found")
    folder = Path(job.folder).resolve()
    path = (folder / name).resolve()
    if folder not in path.parents or not path.is_file():
        raise HTTPException(404, "File not found")
    kind, _ = mimetypes.guess_type(path.name)
    # Evidence is whatever a target sent back, so it's never run: text is shown as text, pictures as pictures,
    # and anything else (HTML included) is downloaded.
    if (kind is None or kind in ("application/json", "application/xml", "application/javascript")
            or (kind.startswith("text/") and kind != "text/html") or path.suffix in (".log", ".nmap")):
        return PlainTextResponse(path.read_text(encoding="utf-8", errors="replace"), headers=EVIDENCE_HEADERS)
    if kind.startswith("image/"):
        return FileResponse(path, headers=EVIDENCE_HEADERS)
    return FileResponse(path, headers=EVIDENCE_HEADERS, filename=path.name)


# --- exports -------------------------------------------------------------------

def _download(content: str, filename: str, media_type: str) -> Response:
    return Response(content, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _export_name(engagement: Engagement, suffix: str) -> str:
    from app.core import slugify
    return f"{slugify(engagement.name)}-{engagement.id}-{suffix}"


@app.get("/engagements/{engagement_id}/export.zip")
def export_zip(engagement_id: int, request: Request, session: Session = Depends(get_session)):
    """Everything about the engagement in one zip, with a SHA-256 manifest. ?evidence=0 leaves out raw evidence."""
    engagement = get_engagement(session, engagement_id)
    include = request.query_params.get("evidence", "1") != "0"
    try:
        result = export.build_zip(session, engagement, include_evidence=include)
    except export.NotEnoughSpace as exc:
        log_activity(session, engagement_id, "export failed", str(exc))
        return RedirectResponse(f"/engagements/{engagement_id}/findings?export_error=space", status_code=303)
    log_activity(session, engagement_id, "evidence exported",
                 f"{result.filename}: {result.files} file(s){'' if include else ', raw evidence left out'}. "
                 f"SHA256SUMS sha256 {result.manifest_sha256}")
    return FileResponse(result.path, media_type="application/zip", filename=result.filename,
                        headers={"X-RunBook-Manifest-SHA256": result.manifest_sha256},
                        background=BackgroundTask(result.path.unlink, missing_ok=True))


@app.get("/engagements/{engagement_id}/findings.csv")
def export_findings_csv(engagement_id: int, session: Session = Depends(get_session)):
    engagement = get_engagement(session, engagement_id)
    return _download(export.findings_csv(session, engagement), _export_name(engagement, "findings.csv"), "text/csv")


@app.get("/engagements/{engagement_id}/issues.csv")
def export_issues_csv(engagement_id: int, session: Session = Depends(get_session)):
    engagement = get_engagement(session, engagement_id)
    return _download(export.issues_csv(session, engagement), _export_name(engagement, "issues.csv"), "text/csv")


@app.get("/engagements/{engagement_id}/findings.json")
def export_findings_json(engagement_id: int, session: Session = Depends(get_session)):
    engagement = get_engagement(session, engagement_id)
    return _download(json.dumps(export.findings_json(session, engagement), indent=2),
                     _export_name(engagement, "findings.json"), "application/json")


@app.get("/engagements/{engagement_id}/findings.md")
def export_findings_markdown(engagement_id: int, request: Request, session: Session = Depends(get_session)):
    """Issues as Markdown: ?ids=1,2 for the issue(s) containing those findings (Copy as Markdown),
    otherwise all of them except false positives and info (?info=1 keeps info). ?by=issue lists each kind of
    issue once with every place it affects."""
    engagement = get_engagement(session, engagement_id)
    raw = request.query_params.get("ids")
    ids = {int(i) for i in raw.split(",") if i.strip().isdigit()} if raw is not None else None
    if ids is not None:
        owned = set(session.exec(select(Finding.id).where(Finding.engagement_id == engagement_id,
                                                          col(Finding.id).in_(ids)))) if ids else set()
        if not ids or owned != ids:
            raise HTTPException(404, "Finding not found in this engagement")
    text = export.findings_markdown(session, engagement, ids, include_info=request.query_params.get("info") == "1",
                                    by_issue=request.query_params.get("by") == "issue")
    return PlainTextResponse(text, media_type="text/markdown; charset=utf-8")


# --- notifications ---------------------------------------------------------------

NOTIFY_ACTIONS = ("job finished", "job failed", "job stopped", "job refused")


@app.get("/notifications")
def notifications(after: int | None = None, session: Session = Depends(get_session)):
    """Jobs that ended since the cursor, for browser notifications. The cursor is the activity log's
    id: the runner logs a job's end only after its results are saved, so nothing is missed or early.
    Without a cursor, returns only the current one, so turning notifications on doesn't replay history."""
    from sqlmodel import func
    latest = session.exec(select(func.max(Activity.id))).one() or 0
    events = []
    if after is not None:
        rows = list(session.exec(select(Activity).where(Activity.id > after, col(Activity.action).in_(NOTIFY_ACTIONS))
                                 .order_by(col(Activity.id)).limit(50)))
        if len(rows) == 50:
            latest = rows[-1].id   # more to come: the next poll picks up from here
        for row in rows:
            match = re.match(r"Job #(\d+)", row.detail)
            job = session.get(Job, int(match[1])) if match else None
            if not job:
                continue
            engagement = session.get(Engagement, job.engagement_id)
            severe = list(session.exec(select(Finding.severity).where(
                Finding.job_id == job.id, col(Finding.severity).in_(("critical", "high")))))
            module = get_module(job.module)
            events.append({
                "id": row.id, "job_id": job.id, "status": job.status, "tool": module.name if module else job.module,
                "target": job.target, "engagement": engagement.name if engagement else "",
                "engagement_id": job.engagement_id, "summary": job.summary or job.error,
                "parse_status": job.parse_status,
                "critical": severe.count("critical"), "high": severe.count("high"),
            })
    queue_empty = session.exec(select(Job.id).where(col(Job.status).in_(ACTIVE))).first() is None
    return {"cursor": latest, "events": events, "queue_empty": queue_empty}


# --- tool check ----------------------------------------------------------------

@app.get("/tools")
def tools_page(request: Request):
    tools, checked_at = toolcheck.check_tools(refresh=request.query_params.get("refresh") == "1")
    env = toolcheck.environment_checks()
    missing = {toolcheck.package_of(s.module) for s in tools if not s.installed and toolcheck.package_of(s.module)}
    missing |= {c.install for c in env if c.install}
    allowed = {pkg: toolcheck.can_install(pkg) for pkg in missing}
    packages = toolcheck.installable_packages()
    need_sudo_rule = any(not ok and packages.get(pkg, ("apt",))[0] != "pipx" for pkg, ok in allowed.items())
    programs = toolcheck.programs(tools)
    env.sort(key=lambda c: {"fail": 0, "warn": 1}.get(c.state, 2))
    return page(request, "tools.html", programs=programs, env=env,
                attention=sum(p.state != "ok" for p in programs), env_attention=sum(c.state != "ok" for c in env), checked_at=datetime.fromtimestamp(checked_at),
                allowed=allowed, manual=toolcheck.manual_command, installer=toolcheck.installer,
                need_sudo_rule=need_sudo_rule,
                error=request.query_params.get("error", ""))


@app.get("/settings")
def settings_page(request: Request, session: Session = Depends(get_session)):
    """RunBook-wide settings: concurrency, display mode, and the tool check and backups controls."""
    tools, checked_at = toolcheck.check_tools()   # cached — don't re-run every check on each open
    progs = toolcheck.programs(tools)
    stale = backup.staleness(session)
    return page(request, "settings.html", tab="settings", time_limits=TIME_LIMITS, max_job_hours=settings.max_job_hours,
                max_concurrent=settings.max_concurrent_jobs, conc_options=concurrency_options(),
                tool_ready=sum(1 for p in progs if p.state == "ok"), tool_total=len(progs),
                tool_checked_at=datetime.fromtimestamp(checked_at),
                overdue=stale, backup_stale=stale is not None)


@app.get("/tools/install-stream")
async def install_stream(request: Request, after: int = 0):
    """Stream a running install's output, so the Tool check page shows it live instead of reloading
    the whole page every couple of seconds. `after` is how many lines the page already shows."""
    async def events():
        index = max(0, after)
        while True:
            if await request.is_disconnected():
                return
            new, status = toolcheck.installer.tail(index)
            for line in new:
                yield f"data: {json.dumps(line)}\n\n"
            index += len(new)
            if status != "running":
                yield f"event: end\ndata: {json.dumps({'status': status})}\n\n"
                return
            if not new:
                yield ": keep-alive\n\n"
            await asyncio.sleep(0.5)

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.post("/tools/install/{package}")
def install_tool(package: str):
    try:
        toolcheck.installer.start(package)
    except ValueError as exc:
        return RedirectResponse("/tools?error=" + quote(str(exc)), status_code=303)
    return RedirectResponse("/tools#install", status_code=303)


# --- findings ------------------------------------------------------------------

def _rating(severity: str) -> str:
    """A rating to store: a severity, or "tool" to go back to the tool's own."""
    if severity == "tool":
        return ""
    if severity not in SEVERITIES:
        raise HTTPException(400, "Unknown severity")
    return severity


def _retest(value: str) -> str:
    """A retest state to store: fixed, present, or "none" for not retested."""
    if value not in ("none", "fixed", "present"):
        raise HTTPException(400, "Unknown retest state")
    return "" if value == "none" else value


@app.post("/engagements/{engagement_id}/findings/bulk")
def bulk_update(engagement_id: int, ids: str = Form(""), triage: str = Form(""), notes: str | None = Form(None),
                severity: str = Form(""), retest: str = Form(""), session: Session = Depends(get_session)):
    """Set the triage state, your severity rating, the retest state or the notes of several findings of one engagement at once:
    the findings ticked on the Findings tab, or every source of a merged issue."""
    get_engagement(session, engagement_id)
    if triage and triage not in TRIAGE:
        raise HTTPException(400, "Unknown triage state")
    rating = _rating(severity) if severity else None
    retested = _retest(retest) if retest else None
    if not triage and notes is None and rating is None and retested is None:
        raise HTTPException(400, "Nothing to change")
    wanted = {int(i) for i in ids.split(",") if i.strip().isdigit()}
    findings = list(session.exec(select(Finding).where(Finding.engagement_id == engagement_id,
                                                       col(Finding.id).in_(wanted)))) if wanted else []
    if len(findings) != len(wanted):
        raise HTTPException(400, "Some of those findings don't belong to this engagement")
    changed, rated, noted, checked = [], [], [], []
    for finding in findings:
        if triage and finding.triage != triage:
            changed.append(f"#{finding.id} {finding.triage} -> {triage}")
            finding.triage = triage
        if rating is not None and finding.rating != rating:
            before, finding.rating = finding.rated_severity, rating
            rated.append(f"#{finding.id} {before} -> {finding.rated_severity}")
        if retested is not None and finding.retest != retested:
            checked.append(f"#{finding.id}")
            finding.retest = retested
        if notes is not None and finding.notes != notes:
            noted.append(f"#{finding.id}")
            finding.notes = notes
        session.add(finding)
    session.commit()
    if changed:
        log_activity(session, engagement_id, "findings updated",
                     f"Bulk triage of {len(changed)} finding(s) to {TRIAGE[triage]}: {', '.join(changed)}")
    if rated:
        log_activity(session, engagement_id, "findings updated",
                     f"Severity of {len(rated)} finding(s) set to {rating or 'the tool rating'}: {', '.join(rated)}")
    if checked:
        log_activity(session, engagement_id, "findings updated",
                     f"Retest of {len(checked)} finding(s) set to {RETEST[retested]}: {', '.join(checked)}")
    if noted:
        log_activity(session, engagement_id, "findings updated",
                     f"Notes set on {len(noted)} finding(s): {', '.join(noted)}")
    return {"ok": True, "changed": len(changed), "rated": len(rated), "noted": len(noted)}


@app.post("/findings/{finding_id}")
def update_finding(finding_id: int, triage: str | None = Form(None), notes: str | None = Form(None),
                   severity: str = Form(""), retest: str = Form(""), session: Session = Depends(get_session)):
    finding = session.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404, "Finding not found")
    changes = []
    if triage is not None:
        if triage not in TRIAGE:
            raise HTTPException(400, "Unknown triage state")
        if triage != finding.triage:
            changes.append(f"triage {finding.triage} -> {triage}")
            finding.triage = triage
    if severity and (rating := _rating(severity)) != finding.rating:
        before, finding.rating = finding.rated_severity, rating
        changes.append(f"severity {before} -> {finding.rated_severity}" + ("" if rating else " (the tool's rating)"))
    if retest and (retested := _retest(retest)) != finding.retest:
        finding.retest = retested
        changes.append(f"retest: {RETEST[retested]}")
    if notes is not None and notes != finding.notes:
        finding.notes = notes
        changes.append("notes updated")
    session.add(finding)
    session.commit()
    if changes:
        log_activity(session, finding.engagement_id, "finding updated",
                     f"Finding #{finding.id} ({finding.title[:80]}): {', '.join(changes)}")
    return {"ok": True, "triage": finding.triage, "severity": finding.rated_severity}
