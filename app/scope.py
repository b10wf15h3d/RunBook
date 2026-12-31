"""Target normalisation and scope checking.

Scope rules:
- A URL entry allows that URL and paths beneath it (same scheme, host and port). A path that climbs out of
  its folder (../, however it's encoded) is refused as a target, because many servers would resolve it.
- A hostname entry allows the host itself (e.g. an Nmap scan) and any URL on that host, on any port.
- An IP entry allows that IP and any URL on it.
- A network entry (CIDR) allows IPs and sub-networks inside it, and URLs whose host is such an IP.
- No DNS lookups are made: a hostname never matches an IP or network entry.
A URL entry does NOT allow scanning the whole host. Add the hostname to scope if port scanning is allowed.

Anything a tool could read as a different target than the one written here is refused: 203.0.113.10-20 (Nmap
scans a range), 203.0.113.010 (octal to some tools), 127.1, and 203.0.113.5/24 (one address, or 256?). A range
typed into an engagement's scope is turned into the networks that cover exactly it (expand_range).

Jobs can also target a single service, written host:port (e.g. mail.example.com:25 or [2001:db8::1]:22).
A service is in scope wherever its host would be: a hostname, IP or network entry, never a URL entry.
Service targets are only accepted as job targets, not as scope entries.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import date
from functools import lru_cache
from typing import Iterable
from urllib.parse import unquote, urlsplit

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9_-]{1,63}(?<!-)(\.(?!-)[a-z0-9_-]{1,63}(?<!-))*$"
)
_DEFAULT_PORTS = {"http": 80, "https": 443}
# The last label of a name can't be a number (RFC 1123, and no such top-level domain exists). Tools read such a
# "name" as an address or a range: 127.1, 203.0.113.010, 0x7f.1 or Nmap's 203.0.113.10-20.
_NUMERIC_LABEL_RE = re.compile(r"^(\d+(-\d+)?|0x[0-9a-f]*)$")
_RANGE_RE = re.compile(r"^(?P<first>\d{1,3}(?:\.\d{1,3}){3})\s*[-\u2013]\s*(?P<last>\d{1,3}(?:\.\d{1,3}){3}|\d{1,3})$")
WIDE_PREFIX = {4: 16, 6: 48}      # a network wider than this is confirmed before it's added to a scope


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
    if _NUMERIC_LABEL_RE.match(host.rsplit(".", 1)[-1]):
        raise ScopeError(f"'{host}' looks like an IP address or range that tools would read in different ways. Write "
                         "each address in full, or use CIDR for a network, e.g. 203.0.113.0/28")
    if _HOSTNAME_RE.match(host):
        return "host", host
    raise ScopeError(f"'{host}' is not a valid hostname or IP address")


def unsafe_path(path: str) -> bool:
    """Does a URL path climb out of its folder: ../ in any encoding (%2e%2e, %252e, ..%2f, ..;/ or ..\\)?
    Compared as text, /shop/%2e%2e/admin looks like it's beneath /shop, but a server may serve /admin.
    tools/runbook_webcheck.py has its own copy, because it runs without RunBook's packages."""
    for _ in range(5):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    return any(part.split(";", 1)[0] in (".", "..") for part in path.replace("\\", "/").split("/"))


@lru_cache(maxsize=16384)
def normalise(value: str) -> Target:
    """Turn a URL, hostname, IP address or CIDR network into a canonical Target.

    Cached: the Run page checks every tool's targets against every scope entry, so the same few strings are
    parsed again and again. The result depends only on the text, and Target can't be changed.
    """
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
        if unsafe_path(parts.path):
            raise ScopeError("the path must not contain ./ or ../, in any encoding")
        path = re.sub(r"/{2,}", "/", parts.path).rstrip("/")
        return Target("url", host, scheme, port, path)

    if "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ScopeError(f"'{text}' is not a valid network (use CIDR, e.g. 203.0.113.0/28)") from exc
        address = ipaddress.ip_address(text.split("/", 1)[0])
        if address != network.network_address:      # one address, or the whole network it's in?
            raise ScopeError(f"it isn't clear whether you mean one address or {network.num_addresses:,}. Use {network} "
                             f"for the whole network, or {address} for the one address")
        if network.num_addresses == 1:
            return Target("ip", str(network.network_address))
        return Target("network", str(network))

    if text.count(":") == 1 and not text.startswith("["):
        raise ScopeError("to include a port, enter a full URL such as https://host:8443")

    kind, host = _host_kind(text)
    return Target(kind, host)


def expand_range(text: str) -> list[str] | None:
    """An IPv4 range, 203.0.113.10-20 or 203.0.113.10-203.0.113.20, as the fewest addresses and networks that
    cover exactly it. None if the text isn't a range."""
    match = _RANGE_RE.match(text.strip())
    if not match:
        return None
    first, last = match["first"], match["last"]
    if "." not in last:
        last = first.rsplit(".", 1)[0] + "." + last
    try:
        start, end = ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)
    except ValueError as exc:
        raise ScopeError(f"'{text}' is not a valid range of IP addresses") from exc
    if end < start:
        raise ScopeError(f"'{text}' ends before it starts")
    return [str(net.network_address if net.num_addresses == 1 else net)
            for net in ipaddress.summarize_address_range(start, end)]


def is_wide(target: Target) -> bool:
    """A network so large that a typing mistake is likelier than a real scope."""
    if target.kind != "network":
        return False
    network = ipaddress.ip_network(target.host)
    return network.prefixlen < WIDE_PREFIX[network.version]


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
    target: str = ""


def in_scope(entries: Iterable, candidate: Target) -> bool:
    """Is a candidate covered by any of the scope entries (objects with .value)?"""
    for entry in entries:
        try:
            scope_target = normalise(entry.value)
        except ScopeError:
            continue
        if matches(scope_target, candidate):
            return True
    return False


def check_target(engagement, entries: Iterable, target: str, today: date | None = None) -> ScopeResult:
    """The server-side check run before every job: valid, in scope, and within the engagement dates."""
    today = today or date.today()
    try:
        candidate = parse_target(target)
    except ScopeError as exc:
        return ScopeResult(False, f"Invalid target: {exc}")

    if not in_scope(entries, candidate):
        return ScopeResult(False, f"Not in scope: {candidate}", target=str(candidate))
    if today < engagement.start_date:
        return ScopeResult(False, f"Engagement hasn't started (starts {engagement.start_date:%d %b %Y})",
                           str(candidate))
    if today > engagement.end_date:
        return ScopeResult(False, f"Engagement ended on {engagement.end_date:%d %b %Y}", str(candidate))
    return ScopeResult(True, "Allowed (in scope)", str(candidate))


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
