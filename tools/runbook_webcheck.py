"""runbook-webcheck: RunBook's own web checks.

Checks a web target for:
- cookies:     Secure, HttpOnly and SameSite flags, and __Host- / __Secure- prefix rules
- cors:        whether the Access-Control-Allow-Origin header trusts test origins, with credentials
- methods:     what OPTIONS says is allowed, and whether TRACE echoes the request
- redirect:    whether the http:// version of the site redirects to https://
- hostheader:  whether a changed Host or X-Forwarded-Host header is reflected in the response
- securitytxt: whether /.well-known/security.txt exists, and whether it has expired

It only sends GET, OPTIONS and TRACE requests, never follows redirects, and only requests URLs on the
target's scheme, host and port beneath the target's path. The one exception is --http-url, the http://
URL for the redirect check, which RunBook only passes when that URL is in scope too.

It uses only Python's standard library, so it needs nothing installed. Results go to a JSON file
(--json), and every request and response is written to a log (--log) as evidence. Header values given
with -H are never written to the log, the JSON or the terminal: they show as «-H Name».

Exit codes: 0 the checks ran (findings or not), 2 bad arguments, 3 the target couldn't be reached.
"""
from __future__ import annotations

import argparse
import http.client
import json
import re
import secrets
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import unquote, urlsplit, urlunsplit

VERSION = "1.0"
CHECKS = ("cookies", "cors", "methods", "redirect", "hostheader", "securitytxt")
USER_AGENT = f"Mozilla/5.0 (compatible; RunBook-webcheck/{VERSION})"
BODY_LIMIT = 256 * 1024     # bytes read from each response
LOG_BODY = 1500             # characters of each response body written to the log
SKIP_EXTENSIONS = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2",
                   ".ttf", ".eot", ".map", ".pdf", ".zip", ".mp4", ".mp3")
SESSION_NAME = re.compile(r"sess|sid\b|^sid|token|auth|jwt|login|remember|identity|connect\.sid|"
                          r"phpsessid|jsessionid|asp\.net_sessionid|aspxauth|laravel_session", re.I)
ORIGIN_HOST = "runbook-cors-check.invalid"
HOST_MARKER = "runbook-host-check.invalid"
FWD_MARKER = "runbook-fwd-check.invalid"


# --- HTTP ------------------------------------------------------------------------------------

@dataclass
class Response:
    number: int                    # request number in the log
    status: int | None = None      # None when no response came back
    reason: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    error: str = ""                # why there was no response
    refused: bool = False          # the connection was refused (nothing listening)

    def header(self, name: str) -> str:
        """The first value of a header, or "" (case-insensitive)."""
        return next((v for k, v in self.headers if k.lower() == name.lower()), "")

    def all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name.lower()]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def blocked(self) -> bool:
        """An error page, a login wall or a block, not the page itself. Checking it says nothing about the site."""
        return self.status in (401, 403, 429) or (self.status or 0) >= 500

    @property
    def throttled(self) -> bool:
        """The site stopped answering properly part way through. Narrower than blocked: refusing a TRACE or a
        foreign Origin with 403 or 501 is a good answer."""
        return self.status in (429, 502, 503, 504)

    @property
    def unusable(self) -> str:
        """Why this answer to a check decides nothing, or ""."""
        if self.status is None:
            return self.error
        return f"the site answered {self.status}" if self.throttled else ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):   # report redirects, never follow them
        return None


class Client:
    """Sends requests one at a time at no more than `rate` a second, and logs each one."""

    def __init__(self, proxy: str, headers: list[tuple[str, str]], rate: float, timeout: float, log):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE     # self-signed certificates and Burp's CA both work
        proxies = {"http": proxy, "https": proxy} if proxy else {}   # {} also ignores *_PROXY variables
        if proxy:
            # urllib skips the proxy for hosts in NO_PROXY and for local addresses. Everything must go
            # through the proxy the engagement names (Burp), so turn that off. This only affects this process.
            urllib.request.proxy_bypass = lambda host: False
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler(proxies), _NoRedirect(),
                                                  urllib.request.HTTPSHandler(context=context))
        self.extra = headers
        self.secrets = [(value, f"«-H {name}»") for name, value in headers if value]
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self.timeout = timeout
        self.log = log
        self.count = 0
        self._last = 0.0

    def redact(self, text: str) -> str:
        for value, label in self.secrets:
            text = text.replace(value, label)
        return text

    def send(self, method: str, url: str, purpose: str, headers: dict[str, str] | None = None) -> Response:
        wait = self._last + self.interval - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        self.count += 1
        resp = Response(self.count)
        all_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        all_headers.update({k: v for k, v in self.extra})
        all_headers.update(headers or {})
        req = urllib.request.Request(url, method=method, headers=all_headers)
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                resp.status, resp.reason = r.status, r.reason
                resp.headers = list(r.headers.items())
                resp.body = r.read(BODY_LIMIT)
        except urllib.error.HTTPError as exc:      # 3xx, 4xx and 5xx all arrive here
            resp.status, resp.reason = exc.code, str(exc.reason)
            resp.headers = list(exc.headers.items()) if exc.headers else []
            try:
                resp.body = exc.read(BODY_LIMIT)
            except Exception:   # noqa: BLE001 - the body is optional
                resp.body = b""
        except urllib.error.URLError as exc:
            reason = exc.reason
            resp.refused = isinstance(reason, ConnectionRefusedError)
            resp.error = f"{type(reason).__name__}: {reason}" if isinstance(reason, BaseException) else str(reason)
        except (socket.timeout, TimeoutError) as exc:
            resp.error = f"timed out after {self.timeout:g}s ({exc})"
        except (OSError, ValueError, http.client.HTTPException) as exc:   # resets, bad status lines
            resp.error = f"{type(exc).__name__}: {exc}"
        self._write(method, url, purpose, all_headers, resp)
        return resp

    def _write(self, method, url, purpose, headers, resp: Response) -> None:
        if not self.log:
            return
        parts = urlsplit(url)
        lines = [f"### #{resp.number}  {datetime.now():%Y-%m-%d %H:%M:%S}  {purpose}",
                 f"> {method} {url}"]
        shown = dict(headers)
        shown.setdefault("Host", parts.netloc)
        for name, value in shown.items():
            secret = any(name.lower() == n.lower() for n, _ in self.extra) and name not in ("Origin",)
            lines.append(f"> {name}: {'«-H ' + name + '»' if secret else value}")
        if resp.status is None:
            lines.append(f"< no response: {resp.error}")
        else:
            lines.append(f"< {resp.status} {resp.reason}")
            lines += [f"< {k}: {v}" for k, v in resp.headers]
            if resp.body:
                body = resp.text
                more = f"\n< … {len(resp.body) - LOG_BODY} more bytes" if len(body) > LOG_BODY else ""
                lines.append("<\n" + "\n".join("< " + l for l in body[:LOG_BODY].splitlines()) + more)
        self.log.write(self.redact("\n".join(lines)) + "\n\n")
        self.log.flush()


# --- Results ---------------------------------------------------------------------------------

@dataclass
class Issue:
    check: str
    key: str            # stable id, used to merge the same issue across pages
    title: str
    severity: str       # unrated or info
    url: str
    detail: str = ""
    requests: list[int] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"check": self.check, "key": self.key, "title": self.title, "severity": self.severity,
                "url": self.url, "detail": self.detail, "requests": self.requests}


class Results:
    def __init__(self) -> None:
        self.issues: list[Issue] = []
        self.inconclusive: list[dict] = []
        self.skipped: list[dict] = []
        self.passed: list[dict] = []
        self.target_status: int | None = None      # what the target page itself answered

    def issue(self, *args, **kwargs) -> Issue:
        item = Issue(*args, **kwargs)
        self.issues.append(item)
        return item

    def inconclusive_check(self, check: str, url: str, reason: str, number: int) -> None:
        self.inconclusive.append({"check": check, "url": url, "reason": reason, "requests": [number]})

    def skip(self, check: str, reason: str) -> None:
        self.skipped.append({"check": check, "reason": reason})

    def ok(self, check: str, text: str) -> None:
        self.passed.append({"check": check, "result": text})


def say(text: str) -> None:
    print(text, flush=True)


# --- Pages -----------------------------------------------------------------------------------

def origin_of(url: str) -> tuple[str, str, int]:
    p = urlsplit(url)
    return p.scheme, (p.hostname or "").lower(), p.port or (443 if p.scheme == "https" else 80)


def unsafe_path(path: str) -> bool:
    """Does the path climb out of its folder with ../, in any encoding? The same rule as app/scope.py."""
    for _ in range(5):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    return any(part.split(";", 1)[0] in (".", "..") for part in path.replace("\\", "/").split("/"))


def beneath(url: str, target: str) -> bool:
    """Is url on the target's scheme, host and port, at or beneath the target's path?"""
    if origin_of(url) != origin_of(target) or unsafe_path(urlsplit(url).path):
        return False
    base = urlsplit(target).path.rstrip("/")
    path = urlsplit(url).path or "/"
    return not base or path == base or path.startswith(base + "/")


def excluded(url: str, exclude: list[str]) -> bool:
    path = urlsplit(url).path or "/"
    for item in exclude:
        item = "/" + item.strip("/")
        if path == item or path.startswith(item + "/"):
            return True
    return False


def pages_from_katana(path: str, target: str, exclude: list[str], limit: int) -> tuple[list[str], dict[str, int]]:
    """GET endpoints Katana found beneath the target: no query strings, static files or excluded paths."""
    skipped = {"query string": 0, "static file": 0, "excluded": 0, "not GET": 0, "outside target": 0, "error status": 0}
    found: list[str] = []
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    except OSError as exc:
        raise SystemExit(f"runbook-webcheck: can't read --pages-file: {exc}")
    for line in lines:
        try:
            item = json.loads(line)
            request = item["request"]
            url = str(request["endpoint"])
        except (ValueError, KeyError, TypeError):
            continue
        status = (item.get("response") or {}).get("status_code") if isinstance(item.get("response"), dict) else None
        url = urlunsplit(urlsplit(url)._replace(fragment=""))
        if str(request.get("method") or "GET").upper() != "GET":
            skipped["not GET"] += 1
        elif not beneath(url, target):
            skipped["outside target"] += 1
        elif urlsplit(url).query:
            skipped["query string"] += 1
        elif urlsplit(url).path.lower().endswith(SKIP_EXTENSIONS):
            skipped["static file"] += 1
        elif excluded(url, exclude):
            skipped["excluded"] += 1
        elif isinstance(status, int) and (status == 404 or status >= 500):
            skipped["error status"] += 1
        elif url.rstrip("/") != target.rstrip("/") and url not in found:
            found.append(url)
    return found[:limit], {k: v for k, v in skipped.items() if v}


# --- Checks ----------------------------------------------------------------------------------

def parse_set_cookie(value: str) -> dict:
    parts = [p.strip() for p in value.split(";")]
    name, _, val = parts[0].partition("=")
    attrs: dict[str, str] = {}
    for p in parts[1:]:
        if not p:
            continue
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return {"name": name.strip(), "value": val, "attrs": attrs}


def cookie_cleared(c: dict) -> bool:
    """A Set-Cookie that deletes the cookie (expired, or Max-Age 0) isn't worth flagging."""
    attrs = c["attrs"]
    if attrs.get("max-age", "").lstrip("-").isdigit() and int(attrs["max-age"]) <= 0:
        return True
    try:
        return "expires" in attrs and parsedate_to_datetime(attrs["expires"]) < datetime.now(timezone.utc)
    except (TypeError, ValueError):
        return False


def check_cookies(responses: list[tuple[str, Response]], https: bool, results: Results) -> None:
    seen: dict[str, tuple[dict, str, int]] = {}
    for url, resp in responses:
        for header in resp.all("Set-Cookie"):
            c = parse_set_cookie(header)
            if c["name"] and c["name"] not in seen and not cookie_cleared(c):
                seen[c["name"]] = (c, url, resp.number)
    if not seen:
        results.ok("cookies", "no cookies set")
        say("[cookies] no cookies set")
        return
    rows = []
    for name, (c, url, number) in seen.items():
        a = c["attrs"]
        flags = [f for f, on in (("Secure", "secure" in a), ("HttpOnly", "httponly" in a)) if on]
        if "samesite" in a:
            flags.append(f"SameSite={a['samesite'] or '?'}")
        rows.append(f"{name:<24} {' '.join(flags) or '(no flags)':<34} Path={a.get('path', '-')}"
                    + (f"  Domain={a['domain']}" if a.get("domain") else "")
                    + (f"  Max-Age={a['max-age']}" if a.get("max-age") else "")
                    + ("  Expires=" + a["expires"] if a.get("expires") else ""))
        # CSRF tokens are often read by scripts on purpose, so they aren't treated as session cookies.
        session = bool(SESSION_NAME.search(name)) and not re.search(r"csrf|xsrf", name, re.I)
        missing = []
        if https and "secure" not in a:
            missing.append("Secure")
        if session and "httponly" not in a:
            missing.append("HttpOnly")
        samesite = a.get("samesite", "").lower()
        if session and not samesite:
            missing.append("SameSite")
        what = "Session cookie" if session else "Cookie"
        detail = f"Set-Cookie: {name}=…; {'; '.join(header_attrs(a))}\nSeen on {url}"
        if missing:
            title = f"{what} without {', '.join(missing[:-1]) + ' or ' + missing[-1] if len(missing) > 1 else missing[0]}: {name}"
            note = ""
            if missing == ["SameSite"]:
                note = "\nBrowsers treat a missing SameSite as Lax, which limits but doesn't remove cross-site use."
            results.issue("cookies", f"cookie-flags:{name.lower()}:{','.join(m.lower() for m in missing)}", title,
                          "unrated", url, detail + note, [number])
            say(f"[cookies] {name}: missing {', '.join(missing)}")
        if samesite == "none" and "secure" not in a:
            results.issue("cookies", f"cookie-samesite-none:{name.lower()}", f"SameSite=None without Secure: {name}",
                          "unrated", url, detail + "\nBrowsers reject SameSite=None cookies that aren't Secure.", [number])
        if name.startswith("__Host-") and ("secure" not in a or a.get("path") != "/" or "domain" in a):
            results.issue("cookies", f"cookie-prefix:{name.lower()}", f"__Host- cookie breaks the prefix rules: {name}",
                          "unrated", url, detail + "\n__Host- cookies must be Secure, have Path=/ and no Domain.", [number])
        elif name.startswith("__Secure-") and "secure" not in a:
            results.issue("cookies", f"cookie-prefix:{name.lower()}", f"__Secure- cookie without Secure: {name}",
                          "unrated", url, detail, [number])
    results.issue("cookies", "cookies-set", f"Cookies set ({len(seen)})", "info", responses[0][0],
                  "\n".join(rows), [n for _, _, n in seen.values()])
    say(f"[cookies] {len(seen)} cookie(s) set: {', '.join(seen)}")


def header_attrs(a: dict) -> list[str]:
    return [k if not v else f"{k}={v}" for k, v in a.items()] or ["(no attributes)"]


def cors_test_origins(target: str, which: str) -> list[tuple[str, str]]:
    """(kind, origin) pairs sent in the Origin header."""
    scheme, host, port = origin_of(target)
    origins = [("arbitrary", f"https://{ORIGIN_HOST}")]
    if which == "all":
        origins += [("null", "null"),
                    ("starts-with", f"{scheme}://{host}.{ORIGIN_HOST}"),
                    ("ends-with", f"{scheme}://runbook{host}"),]
        if scheme == "https":
            netloc = host if port == 443 else f"{host}:{port}"
            origins.append(("http", f"http://{netloc}"))
    return origins


CORS_TEXT = {
    "arbitrary": ("any origin is trusted", "cors-any-origin"),
    "null": ("the null origin is trusted", "cors-null-origin"),
    "starts-with": ("the origin check can be bypassed with a domain that starts with the site's name", "cors-bypass"),
    "ends-with": ("the origin check can be bypassed with a domain that ends with the site's name", "cors-bypass"),
    "http": ("the site's http:// origin is trusted", "cors-http-origin"),
}


def check_cors(client: Client, pages: list[str], target: str, which: str, results: Results) -> None:
    origins = cors_test_origins(target, which)
    hits: dict[tuple[str, bool], list[tuple[str, int, str, str]]] = {}
    wildcard: list[tuple[str, int]] = []
    errors = 0
    for url in pages:
        reflected_any = False
        for kind, origin in origins:
            resp = client.send("GET", url, f"cors: {kind} origin", {"Origin": origin})
            if resp.unusable:
                errors += 1
                results.inconclusive_check("cors", url, resp.unusable, resp.number)
                continue
            acao, acac = resp.header("Access-Control-Allow-Origin").strip(), resp.header("Access-Control-Allow-Credentials")
            creds = acac.strip().lower() == "true"
            if acao == "*":
                if url not in [u for u, _ in wildcard]:
                    wildcard.append((url, resp.number))
            elif acao and acao == origin:
                if kind == "arbitrary":
                    reflected_any = True
                elif reflected_any and kind in ("starts-with", "ends-with", "http"):
                    continue    # already covered: any origin is trusted
                hits.setdefault((kind, creds), []).append((url, resp.number, acao, acac))
    paths = lambda items: ", ".join(dict.fromkeys(urlsplit(u).path or "/" for u, *_ in items))   # noqa: E731
    for (kind, creds), items in sorted(hits.items(), key=lambda kv: (not kv[0][1], kv[0][0])):
        text, key = CORS_TEXT[kind]
        n = len({u for u, *_ in items})
        where = f"{n} endpoint{'' if n == 1 else 's'}"
        title = f"CORS: {text}{', with credentials' if creds else ''} ({where})"
        sent = dict(origins)[kind]
        url, number, acao, acac = items[0]
        detail = (f"Origin sent: {sent}\nEndpoints: {paths(items)}\n"
                  f"Response: Access-Control-Allow-Origin: {acao}"
                  + (f"\n          Access-Control-Allow-Credentials: {acac}" if acac else ""))
        if not creds:
            detail += "\nWithout Access-Control-Allow-Credentials: true, browsers don't send cookies, so this mainly matters for data that needs no login, or for tokens sent in headers."
        results.issue("cors", f"{key}{'-credentials' if creds else ''}", title, "unrated" if creds else "info",
                      url, detail, [n_ for _, n_, *_ in items][:20])
        say(f"[cors] {paths(items)}: {sent} trusted{' with credentials' if creds else ''}")
    if wildcard:
        results.issue("cors", "cors-wildcard", f"CORS allows any origin without credentials (*) ({len(wildcard)} endpoint{'' if len(wildcard) == 1 else 's'})",
                      "info", wildcard[0][0], "Access-Control-Allow-Origin: *\nBrowsers never send cookies with a * response, "
                      "so this is only a problem for data that needs no login.\nEndpoints: "
                      + ", ".join(dict.fromkeys(urlsplit(u).path or "/" for u, _ in wildcard)), [n for _, n in wildcard][:20])
    if not hits and not wildcard and not errors:
        results.ok("cors", f"none of {len(origins)} test origins trusted on {len(pages)} page(s)")
        say(f"[cors] none of the {len(origins)} test origins trusted on {len(pages)} page(s)")


def check_methods(client: Client, target: str, results: Results) -> None:
    resp = client.send("OPTIONS", target, "methods: OPTIONS")
    if resp.unusable:
        results.inconclusive_check("methods", target, resp.unusable, resp.number)
    else:
        allow = resp.header("Allow") or resp.header("Public")
        if allow:
            methods = [m.strip().upper() for m in allow.split(",") if m.strip()]
            risky = [m for m in methods if m in ("PUT", "DELETE", "PATCH", "PROPFIND", "PROPPATCH", "MKCOL", "COPY",
                                                 "MOVE", "LOCK", "UNLOCK", "CONNECT")]
            detail = f"OPTIONS {urlsplit(target).path or '/'} → {resp.status}, Allow: {allow}"
            if risky:
                detail += f"\nCheck manually whether {', '.join(risky)} work{'s' if len(risky) == 1 else ''} without authorisation."
            results.issue("methods", "methods-allowed", f"HTTP methods allowed: {', '.join(methods)}", "info", target,
                          detail, [resp.number])
            say(f"[methods] OPTIONS: Allow: {allow}")
        else:
            results.ok("methods", f"OPTIONS → {resp.status}, no Allow header")
            say(f"[methods] OPTIONS → {resp.status}, no Allow header")
    token = secrets.token_hex(8)
    resp = client.send("TRACE", target, "methods: TRACE", {"X-RunBook-Trace": token})
    if resp.unusable:
        results.inconclusive_check("methods", target, resp.unusable, resp.number)
    elif resp.status == 200 and token in resp.text:
        echoed = [h for h in ("Cookie", "Authorization") if re.search(rf"^{h}:", resp.text, re.I | re.M)]
        title = "TRACE method enabled (request echoed" + (f", including the {' and '.join(echoed)} header" if echoed else "") + ")"
        results.issue("methods", "trace-enabled", title, "unrated", target,
                      f"TRACE {urlsplit(target).path or '/'} → 200, and the body echoes the request, including the test "
                      "header X-RunBook-Trace (cross-site tracing).", [resp.number])
        say("[methods] TRACE → 200, request echoed")
    elif resp.status == 200:
        results.issue("methods", "trace-200", "TRACE answered 200 without echoing the request", "info", target,
                      "TRACE / → 200, but the response didn't contain the request. Check manually.", [resp.number])
        say("[methods] TRACE → 200, request not echoed")
    else:
        results.ok("methods", f"TRACE → {resp.status}")
        say(f"[methods] TRACE → {resp.status}")


def check_redirect(client: Client, http_url: str, results: Results) -> None:
    resp = client.send("GET", http_url, "redirect: plain http://")
    if resp.status is None:
        if resp.refused:
            results.ok("redirect", f"{http_url} refused the connection: plain HTTP isn't offered")
            say(f"[redirect] {http_url}: connection refused, plain HTTP isn't offered")
        else:
            results.inconclusive_check("redirect", http_url, resp.error, resp.number)
            say(f"[redirect] {http_url}: no response ({resp.error})")
        return
    if resp.throttled:
        results.inconclusive_check("redirect", http_url, resp.unusable, resp.number)
        say(f"[redirect] {http_url}: {resp.unusable}")
        return
    location = resp.header("Location")
    if 300 <= resp.status < 400 and location.lower().startswith("https://"):
        results.ok("redirect", f"{http_url} → {resp.status} {location}")
        say(f"[redirect] {http_url} → {resp.status} to {location}")
    elif 300 <= resp.status < 400:
        results.issue("redirect", "http-redirect-not-https", "HTTP redirects, but not to HTTPS", "unrated", http_url,
                      f"GET {http_url} → {resp.status}, Location: {location or '(none)'}", [resp.number])
        say(f"[redirect] {http_url} → {resp.status} to {location or '(none)'}: not HTTPS")
    elif resp.status < 400:
        results.issue("redirect", "http-not-redirected", "HTTP not redirected to HTTPS", "unrated", http_url,
                      f"GET {http_url} → {resp.status} {resp.reason}: the page is served over plain HTTP "
                      "(no redirect to https://)", [resp.number])
        say(f"[redirect] {http_url} → {resp.status}: no redirect to https://")
    else:
        results.ok("redirect", f"{http_url} → {resp.status} (an error, not content)")
        say(f"[redirect] {http_url} → {resp.status}")


def check_host_header(client: Client, target: str, baseline: Response, results: Results) -> None:
    for header, marker, key, label in (("Host", HOST_MARKER, "host-header-reflected", "Host"),
                                       ("X-Forwarded-Host", FWD_MARKER, "forwarded-host-reflected", "X-Forwarded-Host")):
        resp = client.send("GET", target, f"hostheader: {header}", {header: marker})
        if resp.unusable:
            results.inconclusive_check("hostheader", target, resp.unusable, resp.number)
            continue
        where = []
        if marker in resp.header("Location"):
            where.append("the Location header")
        if marker in resp.text and marker not in baseline.text:
            where.append("the page")
        if where:
            results.issue("hostheader", key, f"{label} header is reflected in {' and '.join(where)}", "unrated", target,
                          f"GET {urlsplit(target).path or '/'} with {header}: {marker} → {resp.status}"
                          + (f", Location: {resp.header('Location')}" if resp.header("Location") else "")
                          + "\nCheck for password-reset poisoning, cache poisoning and routing to other hosts.",
                          [resp.number])
            say(f"[hostheader] {header}: reflected in {' and '.join(where)}")
        else:
            results.ok("hostheader", f"{header} not reflected ({resp.status})")
            say(f"[hostheader] {header}: not reflected ({resp.status})")


def check_security_txt(client: Client, target: str, results: Results) -> None:
    scheme, host, port = origin_of(target)
    root = urlunsplit((scheme, urlsplit(target).netloc, "", "", ""))
    numbers = []
    for path in ("/.well-known/security.txt", "/security.txt"):
        resp = client.send("GET", root + path, "securitytxt")
        numbers.append(resp.number)
        if resp.unusable:
            results.inconclusive_check("securitytxt", root + path, resp.unusable, resp.number)
            return
        if resp.status == 200 and re.search(r"^\s*contact\s*:", resp.text, re.I | re.M):
            expires = re.search(r"^\s*expires\s*:\s*(\S+)", resp.text, re.I | re.M)
            if expires:
                try:
                    when = datetime.fromisoformat(expires[1].replace("Z", "+00:00"))
                    if when.tzinfo is None:
                        when = when.replace(tzinfo=timezone.utc)
                except ValueError:
                    when = None
                if when and when < datetime.now(timezone.utc):
                    results.issue("securitytxt", "securitytxt-expired", "security.txt has expired", "unrated",
                                  root + path, f"Expires: {expires[1]}", [resp.number])
                    say(f"[securitytxt] {path}: expired ({expires[1]})")
                    return
            results.ok("securitytxt", f"{path} found" + (f", expires {expires[1]}" if expires else ", no Expires field"))
            say(f"[securitytxt] {path}: found")
            return
    results.issue("securitytxt", "securitytxt-missing", "No security.txt", "info", root,
                  "/.well-known/security.txt and /security.txt didn't return one (RFC 9116).", numbers)
    say("[securitytxt] not found")


# --- Main ------------------------------------------------------------------------------------

def parse_args(argv):
    p = argparse.ArgumentParser(prog="runbook-webcheck", description="RunBook's web checks.")
    p.add_argument("--url", required=True, help="the target: an http:// or https:// URL")
    p.add_argument("--checks", default=",".join(c for c in CHECKS if c != "hostheader"),
                   help=f"comma-separated: {', '.join(CHECKS)}")
    p.add_argument("--pages-file", default="", help="Katana JSON lines: GET endpoints beneath the target are checked too")
    p.add_argument("--max-pages", type=int, default=25, help="most extra pages taken from --pages-file")
    p.add_argument("--http-url", default="", help="the http:// URL for the redirect check (must be in scope)")
    p.add_argument("--cors-origins", choices=("all", "arbitrary"), default="all")
    p.add_argument("--exclude", default="", help="comma-separated paths never requested, e.g. /logout")
    p.add_argument("-H", "--header", action="append", default=[], help="extra request header, 'Name: value'")
    p.add_argument("--rate", type=float, default=5, help="most requests per second")
    p.add_argument("--timeout", type=float, default=10, help="seconds to wait for each response")
    p.add_argument("--proxy", default="", help="upstream HTTP proxy, e.g. http://127.0.0.1:8080")
    p.add_argument("--json", dest="json_file", default="webcheck.json")
    p.add_argument("--log", dest="log_file", default="webcheck-requests.txt")
    p.add_argument("--version", action="version", version=f"runbook-webcheck {VERSION}")
    args = p.parse_args(argv)
    parts = urlsplit(args.url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        p.error("--url must be an http:// or https:// URL")
    if args.http_url and (urlsplit(args.http_url).scheme != "http"
                          or (urlsplit(args.http_url).hostname or "").lower() != parts.hostname.lower()):
        p.error("--http-url must be an http:// URL on the target's host")
    args.checks = [c.strip() for c in args.checks.split(",") if c.strip()]
    unknown = [c for c in args.checks if c not in CHECKS]
    if unknown:
        p.error(f"unknown check(s): {', '.join(unknown)}")
    headers = []
    for h in args.header:
        name, sep, value = h.partition(":")
        if not sep or not name.strip():
            p.error(f"-H must look like 'Name: value' (got {h.split(':', 1)[0]!r})")
        headers.append((name.strip(), value.strip()))
    args.headers = headers
    args.exclude = [e.strip() for e in args.exclude.split(",") if e.strip()]
    return args


def main(argv=None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    target = args.url.rstrip("/") if urlsplit(args.url).path not in ("", "/") else urlunsplit(urlsplit(args.url)._replace(path="/"))
    https = urlsplit(target).scheme == "https"
    started = datetime.now()
    results = Results()
    with open(args.log_file, "w", encoding="utf-8") as log:
        log.write(f"runbook-webcheck {VERSION} request log · target {target} · started {started:%Y-%m-%d %H:%M:%S}\n"
                  f"Proxy: {args.proxy or 'none'} · TLS certificates not verified · redirects never followed\n\n")
        client = Client(args.proxy, args.headers, args.rate, args.timeout, log)

        pages, page_skips = [target], {}
        if args.pages_file:
            extra, page_skips = pages_from_katana(args.pages_file, target, args.exclude, args.max_pages)
            pages += extra
        say(f"runbook-webcheck {VERSION} · {target} · {len(pages)} page(s)"
            + (f" (1 target + {len(pages) - 1} from {args.pages_file})" if len(pages) > 1 else "")
            + f" · {args.rate:g} req/s" + (f" · proxy {args.proxy}" if args.proxy else ""))
        if args.headers:
            say("[headers] " + ", ".join(f"{n} «-H {n}»" for n, _ in args.headers))
        if page_skips:
            say("[pages] left out: " + ", ".join(f"{n} {why}" for why, n in page_skips.items()))

        # One plain GET of each page: the baseline, and where cookies come from.
        baseline: list[tuple[str, Response]] = []
        for url in pages:
            resp = client.send("GET", url, "page")
            if resp.status is None and url == target:
                say(f"Couldn't reach {target}: {resp.error}")
                write_json(args, target, started, pages, client, results, status="unreachable", error=resp.error)
                return 3
            if url == target:
                results.target_status = resp.status
            if resp.status is None:
                results.inconclusive_check("page", url, resp.error, resp.number)
            elif resp.blocked:
                results.inconclusive_check("page", url, f"answered {resp.status}", resp.number)
                say(f"[pages] {url} answered {resp.status}, so it isn't checked")
            else:
                baseline.append((url, resp))
        if not baseline:
            say(f"{target} answered {results.target_status}: nothing was checked")
            write_json(args, target, started, pages, client, results, status="blocked",
                       error=f"it answered {results.target_status}")
            return 0
        target_page = next((resp for url, resp in baseline if url == target), None)
        if target_page is None:
            for check in ("methods", "hostheader"):
                if check in args.checks:
                    results.skip(check, f"the target page answered {results.target_status}")

        if "cookies" in args.checks:
            check_cookies(baseline, https, results)
        if "cors" in args.checks:
            check_cors(client, [u for u, _ in baseline], target, args.cors_origins, results)
        if "methods" in args.checks and target_page:
            check_methods(client, target, results)
        if "redirect" in args.checks:
            if not https:
                results.skip("redirect", "the target is already http://")
            elif not args.http_url:
                results.skip("redirect", "the http:// version of the site isn't in scope, so it wasn't requested")
                say("[redirect] skipped: http:// isn't in scope")
            else:
                check_redirect(client, args.http_url, results)
        if "hostheader" in args.checks and target_page:
            check_host_header(client, target, target_page, results)
        if "securitytxt" in args.checks:
            if urlsplit(target).path not in ("", "/"):
                results.skip("securitytxt", "the target is beneath the site root, and the root isn't in scope")
                say("[securitytxt] skipped: the site root isn't the target")
            else:
                check_security_txt(client, target, results)

    issues = [i for i in results.issues if i.severity != "info"]
    say(f"done: {client.count} requests, {len(issues)} issue(s) to rate, {len(results.inconclusive)} inconclusive")
    write_json(args, target, started, pages, client, results)
    return 0


def write_json(args, target, started, pages, client, results: Results, status="completed", error="") -> None:
    data = {
        "tool": "runbook-webcheck", "version": VERSION, "status": status, "error": error, "target": target,
        "target_status": results.target_status, "started": started.isoformat(timespec="seconds"), "finished": datetime.now().isoformat(timespec="seconds"),
        "checks": args.checks, "pages": pages, "requests": client.count, "proxy": args.proxy,
        "headers": [f"{n}: «-H {n}»" for n, _ in args.headers],
        "issues": [i.as_dict() for i in results.issues], "inconclusive": results.inconclusive,
        "skipped": results.skipped, "passed": results.passed,
    }
    text = client.redact(json.dumps(data, indent=2))
    with open(args.json_file, "w", encoding="utf-8") as fh:
        fh.write(text + "\n")


if __name__ == "__main__":
    sys.exit(main())
