"""Target normalisation and scope checking.

Scope rules:
- A URL entry allows that URL and paths beneath it (same scheme, host and port).
- A hostname entry allows the host itself (e.g. an Nmap scan) and any URL on that host, on any port.
- An IP entry allows that IP and any URL on it.
- A network entry (CIDR) allows IPs and sub-networks inside it, and URLs whose host is such an IP.
- No DNS lookups are made: a hostname never matches an IP or network entry.
A URL entry does NOT allow scanning the whole host. Add the hostname to scope if port scanning is allowed.

Jobs can also target a single service, written host:port (e.g. mail.example.com:25 or [2001:db8::1]:22).
A service is in scope wherever its host would be: a hostname, IP or network entry, never a URL entry.
Service targets are only accepted as job targets, not as scope entries.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import date
from typing import Iterable
from urllib.parse import urlsplit

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9_-]{1,63}(?<!-)(\.(?!-)[a-z0-9_-]{1,63}(?<!-))*$"
)
_DEFAULT_PORTS = {"http": 80, "https": 443}


class ScopeError(ValueError):
    """Raised when a target can't be understood."""


@dataclass(frozen=True)
class Target:
    kind: str                 # url, host, ip, network, service (host:port)
    host: str                 # hostname, IP address or network
    scheme: str = ""
    port: int | None = None   # only stored when not the scheme's default
    path: str = ""

    @property
    def effective_port(self) -> int | None:
        if self.kind == "service":
            return self.port
        if self.kind != "url":
            return None
        return self.port or _DEFAULT_PORTS[self.scheme]

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        if self.kind == "service":
            return f"{host}:{self.port}"
        if self.kind != "url":
            return self.host
        port = f":{self.port}" if self.port else ""
        return f"{self.scheme}://{host}{port}{self.path}"


def _host_kind(host: str) -> tuple[str, str]:
    """Validate a bare host and return (kind, normalised host)."""
    host = host.strip().strip("[]").lower().rstrip(".")
    try:
        return "ip", str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if _HOSTNAME_RE.match(host):
        return "host", host
    raise ScopeError(f"'{host}' is not a valid hostname or IP address")


def normalise(value: str) -> Target:
    """Turn a URL, hostname, IP address or CIDR network into a canonical Target."""
    text = (value or "").strip()
    if not text:
        raise ScopeError("target is empty")
    if any(ch.isspace() for ch in text):
        raise ScopeError("target must not contain spaces")

    if "://" in text:
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        if scheme not in _DEFAULT_PORTS:
            raise ScopeError("only http:// and https:// URLs are supported")
        if parts.username or parts.password:
            raise ScopeError("URLs must not contain credentials")
        if parts.query or parts.fragment:
            raise ScopeError("remove the query string or fragment from the URL")
        if not parts.hostname:
            raise ScopeError("URL has no host")
        try:
            port = parts.port
        except ValueError as exc:
            raise ScopeError("URL has an invalid port") from exc
        _, host = _host_kind(parts.hostname)
        if port == _DEFAULT_PORTS[scheme]:
            port = None
        path = re.sub(r"/{2,}", "/", parts.path).rstrip("/")
        return Target("url", host, scheme, port, path)

    if "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ScopeError(f"'{text}' is not a valid network (use CIDR, e.g. 203.0.113.0/28)") from exc
        if network.num_addresses == 1:
            return Target("ip", str(network.network_address))
        return Target("network", str(network))

    if text.count(":") == 1 and not text.startswith("["):
        raise ScopeError("to include a port, enter a full URL such as https://host:8443")

    kind, host = _host_kind(text)
    return Target(kind, host)


_SERVICE_RE = re.compile(r"^(?:\[(?P<v6>[0-9a-fA-F:.]+)\]|(?P<host>[^\s:/\[\]]+)):(?P<port>\d{1,5})$")


def service_target(host: str, port: int) -> str:
    """The canonical host:port form of a discovered service."""
    return str(Target("service", host.lower(), port=int(port)))


def parse_target(value: str) -> Target:
    """Like normalise(), but also accepts a service written host:port. Used for job targets."""
    text = (value or "").strip()
    match = _SERVICE_RE.match(text)
    if match and "://" not in text:
        port = int(match["port"])
        if not 1 <= port <= 65535:
            raise ScopeError("port must be between 1 and 65535")
        kind, host = _host_kind(match["v6"] or match["host"])
        return Target("service", host, port=port)
    return normalise(text)


def _ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def matches(scope: Target, candidate: Target) -> bool:
    """Is the candidate covered by a single scope entry?"""
    if scope.kind == "url":
        if candidate.kind != "url":
            return False
        if (scope.scheme, scope.host, scope.effective_port) != (
            candidate.scheme, candidate.host, candidate.effective_port
        ):
            return False
        return not scope.path or candidate.path == scope.path or candidate.path.startswith(scope.path + "/")

    if candidate.kind == "network":
        if scope.kind != "network":
            return False
        cand_net = ipaddress.ip_network(candidate.host)
        scope_net = ipaddress.ip_network(scope.host)
        return cand_net.version == scope_net.version and cand_net.subnet_of(scope_net)

    if scope.kind == "host":
        return candidate.host == scope.host
    if scope.kind == "ip":
        return candidate.host == scope.host
    if scope.kind == "network":
        ip = _ip(candidate.host)
        return ip is not None and ip in ipaddress.ip_network(scope.host)
    return False


@dataclass
class ScopeResult:
    allowed: bool
    reason: str
    production: bool = False
    target: str = ""


def in_scope(entries: Iterable, candidate: Target) -> tuple[bool, bool]:
    """Return (matched, production) for a candidate against scope entries (objects with .value/.production)."""
    matched = False
    production = False
    for entry in entries:
        try:
            scope_target = normalise(entry.value)
        except ScopeError:
            continue
        if matches(scope_target, candidate):
            matched = True
            production = production or bool(entry.production)
    return matched, production


def check_target(engagement, entries: Iterable, target: str, today: date | None = None) -> ScopeResult:
    """The server-side check run before every job: valid, in scope, and within the engagement dates."""
    today = today or date.today()
    try:
        candidate = parse_target(target)
    except ScopeError as exc:
        return ScopeResult(False, f"Invalid target: {exc}")

    matched, production = in_scope(entries, candidate)
    if not matched:
        return ScopeResult(False, f"Not in scope: {candidate}", target=str(candidate))
    if today < engagement.start_date:
        return ScopeResult(False, f"Engagement hasn't started (starts {engagement.start_date:%d %b %Y})",
                           production, str(candidate))
    if today > engagement.end_date:
        return ScopeResult(False, f"Engagement ended on {engagement.end_date:%d %b %Y}",
                           production, str(candidate))
    label = "production" if production else "non-production"
    return ScopeResult(True, f"Allowed ({label} target)", production, str(candidate))


def engagement_status(engagement, today: date | None = None) -> tuple[str, str]:
    """Return (label, kind) for the engagement status pill. kind is ok, pending or ended."""
    today = today or date.today()
    if today < engagement.start_date:
        days = (engagement.start_date - today).days
        return (f"Starts in {days} day{'s' if days != 1 else ''}", "pending")
    if today > engagement.end_date:
        return ("Ended", "ended")
    total = (engagement.end_date - engagement.start_date).days + 1
    day = (today - engagement.start_date).days + 1
    return (f"Day {day} of {total}", "ok")
