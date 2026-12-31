"""Authentication profiles: how web tools authenticate to an in-scope URL, and checks that the session
is still logged in.

A profile either has headers RunBook sends ("headers" mode), or relies on Burp's session handling rules
to add the session to traffic going through the engagement's proxy ("burp" mode). Either way it can
have a logged-in check: a URL RunBook requests before a job starts, every few minutes while it runs,
and after it ends, to record when a session expired.

Header values are secrets. Commands, command.txt and the activity log only ever hold placeholders such
as «Admin user: Cookie»; the job runner swaps in the real values when it starts the tool, and replaces
them again (and their URL-encoded and cookie-value forms) in the live output and stdout.log. Raw tool
output files are evidence and are kept as the tool wrote them, so they can contain session values.
"""
from __future__ import annotations

import http.client
import re
import ssl
from dataclasses import dataclass
from datetime import date, datetime
from urllib.parse import quote, urlsplit

from sqlmodel import Session, select

from app.db import log_activity
from app.models import AuthProfile, Engagement, ScopeEntry
from app.scope import ScopeError, check_target, parse_target

MODES = {"headers": "RunBook sends these headers", "burp": "Burp keeps the session"}
CHECK_KINDS = {"contains": "has status 200 and contains", "status": "has status 200",
               "not_redirect": "doesn't redirect to"}
INTERVALS = {5: "Every 5 minutes", 2: "Every 2 minutes", 10: "Every 10 minutes", 0: "Only before and after"}
ON_EXPIRY = {"mark": "Keep running, and mark the job", "stop": "Stop the job"}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$")
HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
BODY_LIMIT = 512 * 1024
USER_AGENT = "Mozilla/5.0 (compatible; RunBook session check)"


# --- headers and placeholders -----------------------------------------------------------------

def parse_headers(text: str) -> list[tuple[str, str]]:
    """'Name: value' lines as [(name, value)]. Raises ValueError naming a bad line (never its value)."""
    headers = []
    for number, line in enumerate((text or "").splitlines(), 1):
        if not line.strip():
            continue
        name, sep, value = line.partition(":")
        name, value = name.strip(), value.strip()
        if not sep or not HEADER_NAME_RE.match(name) or not value:
            raise ValueError(f"Header line {number} must look like 'Name: value'")
        if name.lower() in ("host", "content-length", "transfer-encoding", "connection"):
            raise ValueError(f"Header line {number}: RunBook doesn't send a {name} header from a profile")
        headers.append((name, value))
    return headers


def placeholder(profile: AuthProfile, header: str) -> str:
    return f"«{profile.name}: {header}»"


def placeholder_headers(profile: AuthProfile) -> list[tuple[str, str]]:
    """The profile's headers with placeholders for values: what commands and previews show."""
    if profile.mode != "headers":
        return []
    return [(name, placeholder(profile, name)) for name, _ in parse_headers(profile.headers)]


def real_values(profile: AuthProfile) -> dict[str, str]:
    """{placeholder: real value}, for the job runner to fill in when the tool starts."""
    if profile.mode != "headers":
        return {}
    return {placeholder(profile, name): value for name, value in parse_headers(profile.headers)}


def secrets(profile: AuthProfile) -> list[tuple[str, str]]:
    """(secret, placeholder) pairs to replace in output: each value, its URL-encoded form, and each cookie
    value and bearer token on its own (tools often print those without the rest of the header).
    Longest first, so a whole value is replaced before the pieces inside it."""
    pairs: dict[str, str] = {}
    if profile.mode != "headers":
        return []
    for name, value in parse_headers(profile.headers):
        label = placeholder(profile, name)
        pieces = [value, quote(value, safe="")]
        if name.lower() == "cookie":
            for part in value.split(";"):
                _, _, cookie_value = part.partition("=")
                pieces.append(cookie_value.strip())
        if name.lower() == "authorization" and " " in value:
            pieces.append(value.split(" ", 1)[1].strip())
        for piece in pieces:
            if len(piece) >= 6:          # too short to replace safely without mangling other output
                pairs.setdefault(piece, label)
    return sorted(pairs.items(), key=lambda kv: -len(kv[0]))


def redact(text: str, pairs: list[tuple[str, str]]) -> str:
    for secret, label in pairs:
        if secret in text:
            text = text.replace(secret, label)
    return text


def masked(profile: AuthProfile) -> list[str]:
    """Each header with only the last 4 characters of its value, for the profile list."""
    if profile.mode != "headers" or profile.cleared:
        return []
    shown = []
    for name, value in parse_headers(profile.headers):
        if name.lower() == "cookie":
            names = [p.split("=", 1)[0].strip() for p in value.split(";") if p.strip()]
            shown.append(f"{name}: " + ", ".join(f"{n}=••••" for n in names))
        else:
            shown.append(f"{name}: ••••{value[-4:] if len(value) > 8 else ''}")
    return shown


def exclude_list(profile: AuthProfile | None) -> list[str]:
    if not profile:
        return []
    return list(dict.fromkeys("/" + p.strip().strip("/") for p in profile.exclude_paths.splitlines()
                              if p.strip().strip("/")))


# --- which profiles apply ---------------------------------------------------------------------

def covers(applies_to: str, target: str) -> bool:
    """Does a profile for this URL apply to the target: same scheme, host and port, at or beneath its path?"""
    try:
        a, t = parse_target(applies_to), parse_target(target)
    except ScopeError:
        return False
    if a.kind != "url" or t.kind != "url":
        return False
    if (a.scheme, a.host, a.effective_port) != (t.scheme, t.host, t.effective_port):
        return False
    base = a.path.rstrip("/")
    return not base or t.path.rstrip("/") == base or t.path.startswith(base + "/")


def profiles(session: Session, engagement_id: int) -> list[AuthProfile]:
    return list(session.exec(select(AuthProfile).where(AuthProfile.engagement_id == engagement_id)
                             .order_by(AuthProfile.id)))


def profiles_for(session: Session, engagement: Engagement, module, target: str) -> list[AuthProfile]:
    """Profiles offered in a module's Authentication dropdown for this target."""
    if not module.supports_auth or "://" not in target:
        return []
    return [p for p in profiles(session, engagement.id) if covers(p.applies_to, target)]


def unusable(profile: AuthProfile, engagement: Engagement, expired_too: bool = True) -> str:
    """Why a job can't run with this profile now, or "". expired_too=False leaves out an expired session
    (for the "Check session" button, which is how a Burp-kept session is confirmed again)."""
    if profile.cleared:
        return f"{profile.name}'s header values were cleared when the engagement ended"
    if profile.mode == "burp" and not engagement.proxy:
        return f"{profile.name} relies on Burp keeping the session, but the engagement has no proxy set"
    if profile.mode == "headers" and not profile.headers.strip():
        return f"{profile.name} has no header values. Update its values first"
    if profile.status == "expired" and expired_too:
        return (f"{profile.name}'s session expired (checked {profile.checked_at:%H:%M}). Update its values, or check "
                "the session again if Burp has logged back in") if profile.checked_at else f"{profile.name}'s session expired"
    return ""


def choice_label(profile: AuthProfile, engagement: Engagement) -> str:
    """How a profile appears in a panel's Authentication dropdown."""
    if profile.cleared:
        state = "values cleared"
    elif profile.status == "expired":
        state = "session expired"
    elif profile.mode == "burp":
        state = "Burp keeps the session"
    elif profile.status == "ok" and profile.checked_at:
        state = f"logged in, checked {profile.checked_at:%H:%M}"
    elif not profile.check_url:
        state = "no session check"
    else:
        state = "not checked yet"
    return f"{profile.name} · {state}"


def clear_ended_one(profile: AuthProfile, engagement: Engagement, today: date | None = None) -> bool:
    """Clear one profile's header values if the engagement has ended and the profile says to. The caller
    saves it. Returns True if it was cleared now."""
    if (today or date.today()) <= engagement.end_date or not profile.clear_on_end or profile.cleared:
        return False
    profile.headers, profile.cleared, profile.status = "", True, "cleared"
    profile.status_detail = f"Header values cleared when the engagement ended ({engagement.end_date:%d %b %Y})"
    return True


def clear_ended(session: Session, engagement: Engagement, today: date | None = None) -> int:
    """Clear the header values of profiles set to be cleared, once the engagement has ended."""
    today = today or date.today()
    if today <= engagement.end_date:
        return 0
    count = 0
    for profile in profiles(session, engagement.id):
        if clear_ended_one(profile, engagement, today):
            session.add(profile)
            count += 1
            log_activity(session, engagement.id, "auth profile cleared",
                         f"{profile.name}: header values cleared because the engagement ended")
    if count:
        session.commit()
    return count


# --- the logged-in check ----------------------------------------------------------------------

@dataclass
class CheckResult:
    ok: bool | None          # True logged in, False not logged in, None no usable response
    status: int | None
    text: str                # e.g. "200, contains “Sign out”" or "302 to /login"
    at: datetime


def http_get(url: str, headers: dict[str, str], proxy: str, timeout: float = 15) -> tuple[int, dict, bytes]:
    """One GET, never following redirects, through the proxy if one is set (always, even for local
    addresses), without verifying TLS certificates (so self-signed ones and Burp's CA both work)."""
    parts = urlsplit(url)
    host, port = parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    send = {"User-Agent": USER_AGENT, "Accept": "*/*", **headers}
    if proxy:
        p = urlsplit(proxy if "://" in proxy else "http://" + proxy)
        if parts.scheme == "https":
            conn = http.client.HTTPSConnection(p.hostname, p.port or 8080, timeout=timeout, context=context)
            conn.set_tunnel(host, port)
        else:
            conn = http.client.HTTPConnection(p.hostname, p.port or 8080, timeout=timeout)
            path = url
    elif parts.scheme == "https":
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers=send)
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read(BODY_LIMIT)
    finally:
        conn.close()


def judge(profile: AuthProfile, status: int, headers: dict, body: bytes) -> tuple[bool, str]:
    """Logged in or not, by the profile's rule, and a short description of the response."""
    location = headers.get("location", "")
    shown = f"{status}" + (f" to {location}" if 300 <= status < 400 and location else "")
    text = profile.check_text
    if profile.check_kind == "status":
        return status == 200, shown
    if profile.check_kind == "not_redirect":
        redirected = 300 <= status < 400 and (not text or text in location)
        return not redirected and status < 400, shown
    contains = bool(text) and text in body.decode("utf-8", errors="replace")
    if status == 200:
        shown += f", {'contains' if contains else 'doesn’t contain'} “{text}”"
    return status == 200 and contains, shown


def run_check(profile: AuthProfile, proxy: str, with_headers: bool = True) -> CheckResult:
    """Request the logged-in check URL. In Burp mode no headers are sent: Burp adds the session."""
    now = datetime.now()
    headers = dict(parse_headers(profile.headers)) if (with_headers and profile.mode == "headers") else {}
    try:
        status, resp_headers, body = http_get(profile.check_url, headers, proxy)
    except (OSError, http.client.HTTPException, ValueError) as exc:
        return CheckResult(None, None, f"no response ({type(exc).__name__}: {exc})", now)
    ok, text = judge(profile, status, resp_headers, body)
    return CheckResult(ok, status, text, now)


def check_refused(session: Session, engagement: Engagement, profile: AuthProfile) -> str:
    """Why the logged-in check mustn't be sent now, or "": it's a request to the client like any other, so the
    scope and the engagement's dates apply to it. Called before every run_check()."""
    if not profile.check_url:
        return ""
    entries = session.exec(select(ScopeEntry).where(ScopeEntry.engagement_id == engagement.id)).all()
    result = check_target(engagement, entries, profile.check_url)
    return "" if result.allowed else result.reason


def check_profile(session: Session, engagement: Engagement, profile: AuthProfile, compare: bool = False) -> dict:
    """The "Check session" button: check, save the result on the profile, log it. With compare, also
    request the page without the headers, to show the headers are what logs it in."""
    if not profile.check_url:
        return {"ok": None, "text": "This profile has no logged-in check URL"}
    reason = unusable(profile, engagement, expired_too=False)
    if reason:
        return {"ok": None, "text": reason}
    reason = check_refused(session, engagement, profile)
    if reason:
        if profile.status == "unchecked":
            profile.status_detail = reason
            session.add(profile)
            session.commit()
        log_activity(session, engagement.id, "auth session check refused", f"{profile.name}: {reason}")
        return {"ok": None, "text": f"Not checked, and nothing was sent. {reason}", "status": profile.status}
    result = run_check(profile, engagement.proxy)
    profile.checked_at = result.at
    profile.status = {True: "ok", False: "expired", None: "error"}[result.ok]
    profile.status_detail = f"GET {urlsplit(profile.check_url).path or '/'} → {result.text}"
    session.add(profile)
    session.commit()
    data = {"ok": result.ok, "text": profile.status_detail, "status": profile.status}
    if compare and profile.mode == "headers" and result.ok:
        bare = run_check(profile, engagement.proxy, with_headers=False)
        data["without"] = bare.text
        data["needs_headers"] = bare.ok is False
    log_activity(session, engagement.id, "auth session checked",
                 f"{profile.name}: {profile.status} ({profile.status_detail})")
    return data
