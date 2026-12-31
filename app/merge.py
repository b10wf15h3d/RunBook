"""Merging duplicate findings: the same issue reported by several tools, or by several runs of one tool,
on the same host and port, shown as one issue with a link to each source.

Findings themselves are never changed or deleted: merging only decides how they're grouped on the
Findings tab and in exports. Each source keeps its own evidence link, triage state and notes, and
setting the triage state of a merged issue sets it on every finding in it.

Two findings are merged when they're about the same host and port and either
- a rule below recognises both as the same issue (e.g. "missing HSTS" from shcheck, Nuclei, Nikto
  and testssl.sh, or a cookie without its security flags from Web checks and Nikto), or
- they come from the same tool with the same title and target, and name the same CVEs and Nuclei template (the
  same finding from a re-run). Values that change from run to run, such as counts, sizes, extracted tokens and
  times, don't make it a new issue. When one run reports two such findings that differ, they're two things that
  share a title, and are told apart by their detail.

FTP and SMB issues are about the machine rather than a site, so for those a name and its address count as one
host when Nmap reported them together ("files.example.com (203.0.113.5)"). Web and TLS issues stay separate,
because one address can serve several sites.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from app.models import Finding

SEVERITY_RANK = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "unrated", "info"))}

# How the merged issue names a header. Others are shown as the tools wrote them.
HEADER_LABELS = {
    "strict-transport-security": "Strict-Transport-Security", "content-security-policy": "Content-Security-Policy",
    "x-frame-options": "X-Frame-Options", "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy", "permissions-policy": "Permissions-Policy",
    "cross-origin-embedder-policy": "Cross-Origin-Embedder-Policy",
    "cross-origin-opener-policy": "Cross-Origin-Opener-Policy",
    "cross-origin-resource-policy": "Cross-Origin-Resource-Policy",
    "x-permitted-cross-domain-policies": "X-Permitted-Cross-Domain-Policies", "clear-site-data": "Clear-Site-Data",
    "server": "Server", "x-powered-by": "X-Powered-By", "x-aspnet-version": "X-AspNet-Version",
    "x-aspnetmvc-version": "X-AspNetMvc-Version",
}
_NIKTO_MISSING = re.compile(r"\b(x-frame-options|x-content-type-options|strict-transport-security|"
                            r"content-security-policy|referrer-policy|permissions-policy)\b.*"
                            r"\b(not present|not set|not defined|is missing|missing)\b", re.I)
_NIKTO_SUGGESTED = re.compile(r"security header missing: ([\w-]+)", re.I)       # Nikto 2.6
_NIKTO_URL = re.compile(r"^Nikto ID \S* · \S* (/\S*)", re.M)                     # where modules/nikto.py puts the item's URL
_NIKTO_DISCLOSURE = re.compile(r"retrieved (x-powered-by|x-aspnet-version|x-aspnetmvc-version) header", re.I)
_NUCLEI_TEMPLATE = re.compile(r"^Template: (\S+)(?: \(([^)]*)\))?", re.M)
# Templates about a readable .git folder. Others called git-… are different issues, such as leaked credentials.
GIT_TEMPLATES = {"git-config", "git-config-nginxoffbyslash", "git-logs-exposure", "git-exposure", "exposed-git"}
_GIT_FOLDER = re.compile(r"/\.git(/|$)")
_TIMES = re.compile(r"\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?|\b\d\d:\d\d:\d\d\b")
_NAMED = re.compile(r"^(\S+) \(([0-9a-fA-F:.]+)\)$")     # Nmap's "name (address)"
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
# A number in a title that counts what was found: "12 endpoint(s) discovered", "TFTP files readable: 3".
_COUNTS = re.compile(r"\b\d+(?= (?:[\w-]+ ){0,2}[\w-]+\(s\))|(?<=files readable: )\d+|(?<=^Caching headers \()\d+")
_EXTRACTED = re.compile(r"^Extracted: .*$", re.M)          # Nuclei: tokens and the like, new each time
_SMB_TITLES = (                                         # (start of the title, lower case; key; merged title)
    ("smb signing", "smb-signing", "SMB signing not required"),
    ("smbv1 enabled", "smb-v1", "SMBv1 enabled"),
    ("null session authentication accepted", "smb-null-session", "SMB null session allowed"),
    ("smb null session allowed", "smb-null-session", "SMB null session allowed"),
    ("guest session authentication accepted", "smb-guest-session", "SMB guest session allowed"),
    ("smb guest session allowed", "smb-guest-session", "SMB guest session allowed"),
    ("no account lockout threshold", "smb-no-lockout", "No account lockout threshold"),
    ("smb: no account lockout threshold", "smb-no-lockout", "No account lockout threshold"),
    ("no minimum password length", "smb-password-length", "No minimum password length"),
    ("smb: no minimum password length", "smb-password-length", "No minimum password length"),
    ("weak minimum password length", "smb-password-length", "Weak minimum password length"),
    ("smb: weak minimum password length", "smb-password-length", "Weak minimum password length"),
)
_SMB_TEMPLATES = {"smb-signing-not-required": ("smb-signing", "SMB signing not required"),
                  "smb-signing": ("smb-signing", "SMB signing not required"),
                  "smb-v1-enabled": ("smb-v1", "SMBv1 enabled"), "smb-v1-supported": ("smb-v1", "SMBv1 enabled")}
_PORT_LABEL = re.compile(r" \(\d+/(?:tcp|udp)\)$")
_SENSITIVE = re.compile(r"^Potentially sensitive path: (\S+)")
_WEBCHECK_COOKIE = re.compile(r"^(?:Session cookie|Cookie) without [A-Za-z, ]+: (\S+)$")
_NIKTO_COOKIE = re.compile(r"\bcookie (\S+) created without the (?:httponly|secure) flag", re.I)


def _header(name: str) -> str:
    return HEADER_LABELS.get(name.lower(), name)


def _missing(header: str) -> tuple[str, str]:
    return f"missing-header:{header.lower()}", f"Missing security header: {_header(header)}"


def _listing(finding: Finding) -> tuple[str, str]:
    """A directory listing, by its path: one on /backup/ and one on /icons/ are different issues."""
    path = ""
    if finding.module == "nikto":
        # Older versions start the message with the path; Nikto 2.6 only gives it in the item's URL.
        in_detail = _NIKTO_URL.search(finding.detail or "")
        path = finding.title.split(":", 1)[0]
        if not path.startswith("/") and in_detail:
            path = in_detail[1]
    elif finding.module == "wpscan":
        path = "/wp-content/uploads/"
    elif finding.module.startswith("nuclei"):
        matched = re.search(r"^Matched at: (\S+)", finding.detail or "", re.M)
        path = urlsplit(matched[1] if matched else finding.target).path
    path = path if path.startswith("/") else ""
    path = path.rstrip("/") + "/" if path else ""
    return "directory-listing" + (f":{path}" if path else ""), "Directory listing enabled" + (f": {path}" if path else "")


def issue_key(finding: Finding) -> tuple[str, str] | None:
    """(key, title) of the issue a finding is about, if a rule recognises it. Findings from different
    tools with the same key, on the same host and port, are the same issue."""
    module, title = finding.module, finding.title
    low = title.lower()
    template, matcher = "", ""
    if module.startswith("nuclei"):      # Nuclei and Nuclei (network)
        match = _NUCLEI_TEMPLATE.search(finding.detail or "")
        if match:
            template, matcher = match[1].lower(), (match[2] or "").lower()

    # Missing security headers
    if module == "shcheck" and title.startswith("Missing security header: "):
        return _missing(title.split(": ", 1)[1].strip())
    if template == "http-missing-security-headers" and matcher:
        return _missing(matcher)
    if module == "nikto":
        match = _NIKTO_SUGGESTED.search(title) or _NIKTO_MISSING.search(title)
        if match:
            return _missing(match[1])
    if module == "testssl" and low.startswith("hsts: not offered"):
        return _missing("strict-transport-security")

    # Headers that disclose software and versions
    if module == "shcheck" and title.startswith("Information disclosure header: "):
        header = title.split(": ", 2)[1].strip()
        return f"disclosure-header:{header.lower()}", f"Information disclosure header: {_header(header)}"
    if module == "nikto":
        match = _NIKTO_DISCLOSURE.search(title)
        if match:
            return f"disclosure-header:{match[1].lower()}", f"Information disclosure header: {_header(match[1])}"

    # TLS protocols and certificates
    if module == "testssl":
        ident, _, message = title.partition(": ")
        offered = "offered" in message.lower() and "not offered" not in message.lower()
        if ident in ("TLS1", "TLS1_1") and offered:
            return "tls-legacy", "Legacy TLS protocols enabled (TLS 1.0 / 1.1)"
        if ident in ("SSLv2", "SSLv3") and offered:
            return "ssl-legacy", "SSL protocols enabled (SSLv2 / SSLv3)"
        if ident == "cert_expirationStatus" and "expired" in message.lower():
            return "cert-expired", "TLS certificate expired"
        if ident.startswith("cert_chain_of_trust") and "self signed" in message.lower().replace("-", " "):
            return "cert-self-signed", "Self-signed TLS certificate"
    if template == "deprecated-tls":
        return "tls-legacy", "Legacy TLS protocols enabled (TLS 1.0 / 1.1)"
    if template == "expired-ssl" or (module == "nmap" and title.startswith("TLS certificate expired")):
        return "cert-expired", "TLS certificate expired"
    if template == "self-signed-ssl":
        return "cert-self-signed", "Self-signed TLS certificate"

    # Exposed files and listings
    sensitive = _SENSITIVE.match(title) if module in ("feroxbuster", "ffuf", "katana") else None
    if ((module == "nmap" and title.startswith("Git repository exposed"))
            or template in GIT_TEMPLATES or (sensitive and _GIT_FOLDER.search(sensitive[1]))):
        return "exposed-git", "Git repository exposed"
    if sensitive:
        return f"sensitive-path:{sensitive[1]}", f"Potentially sensitive path: {sensitive[1]}"
    if ((module == "nikto" and "directory indexing found" in low)
            or "directory-listing" in template or "dir-listing" in template
            or (module == "joomscan" and title == "Directory listing enabled")
            or (module == "wpscan" and low.startswith("upload directory has listing enabled"))):
        return _listing(finding)

    # Cookies, methods and Host header (Web checks, Nikto, Nuclei)
    cookie = (_WEBCHECK_COOKIE.match(title) if module == "webcheck" else
              _NIKTO_COOKIE.search(title) if module == "nikto" else None)
    if cookie:
        return f"cookie-flags:{cookie[1].lower()}", f"Cookie without security flags: {cookie[1]}"
    if ((module == "webcheck" and title.startswith("TRACE method enabled"))
            or (module == "nikto" and "trace method is active" in low)):
        return "trace-enabled", "TRACE method enabled"
    if (module == "webcheck" and title.startswith("Host header is reflected")) or template == "host-header-injection":
        return "host-header-reflected", "Host header is reflected"

    # Services
    if ((module in ("nmap", "ftp", "netexec-ftp") and title.startswith("Anonymous FTP login allowed"))
            or template in ("ftp-anonymous-login", "ftp-anonymous-check")):
        return "ftp-anonymous", "Anonymous FTP login allowed"
    if module in ("nmap", "netexec", "smb"):
        for start, key, name in _SMB_TITLES:
            if low.startswith(start):
                return key, name
    if template in _SMB_TEMPLATES:
        return _SMB_TEMPLATES[template]
    if module in ("netexec", "smb") and title.startswith("Accessible share: "):
        share = title.split(": ", 1)[1].strip()
        return f"smb-share:{share.lower()}", f"Accessible share: {share}"
    if (module == "redis" and title == "Redis: unauthenticated access") or template == "exposed-redis":
        return "redis-no-auth", "Redis: unauthenticated access"
    return None


def location(finding: Finding) -> tuple[str, int | None]:
    """(host, port) a finding is about. Findings are only merged with others at the same place."""
    from app.views import finding_port   # app.views imports this module
    host, port, _ = finding_port(finding)
    return host.lower(), port


def _place(key: str, place: tuple[str, int | None], addresses: dict[str, str]) -> tuple[str, int | None]:
    """Where an issue is, for merging. An SMB issue is about the host, whichever port or script reported it."""
    if key.startswith(("smb-", "ftp-")):
        return addresses.get(place[0], place[0]), None if key.startswith("smb-") else place[1]
    return place


@dataclass
class Issue:
    """One row of the Findings tab: a finding, or several merged ones."""
    key: str
    title: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def ids(self) -> list[int]:
        return [f.id for f in self.findings]

    @property
    def number(self) -> int | None:
        """Its permanent number in the engagement (app/issues.py)."""
        return min((f.issue_number for f in self.findings if f.issue_number), default=None)

    @property
    def label(self) -> str:
        return f"RB-{self.number:03d}" if self.number else ""

    @property
    def group(self) -> tuple[str, str]:
        """(key, title) shared by the same issue on other hosts, for "Group by issue"."""
        recognised = issue_key(self.findings[0])
        if recognised:
            return recognised
        title = _PORT_LABEL.sub("", self.findings[0].title)
        return f"{self.findings[0].module}:{title}", title

    @property
    def retest(self) -> str:
        """Its state after a retest: "" (not retested), fixed or present. Still there if any source says so."""
        states = {f.retest for f in self.findings}
        return "present" if "present" in states else "fixed" if states == {"fixed"} else ""

    @property
    def merged(self) -> bool:
        return len(self.findings) > 1

    @property
    def _counted(self) -> list[Finding]:
        """The sources that count towards the severity: not the ones marked false positive."""
        return [f for f in self.findings if f.triage != "false_positive"] or self.findings

    @property
    def severity(self) -> str:
        """Your rating if you've set one (so a later run of a tool doesn't change it), else the tools'."""
        ratings = [f.rating for f in self._counted if f.rating]
        return min(ratings, key=lambda s: SEVERITY_RANK.get(s, 9)) if ratings else self.tool_severity

    @property
    def tool_severity(self) -> str:
        """The highest severity any tool gave it."""
        return min((f.severity for f in self._counted), key=lambda s: SEVERITY_RANK.get(s, 9))

    @property
    def triage(self) -> str:
        states = {f.triage for f in self.findings}
        return states.pop() if len(states) == 1 else "mixed"

    @property
    def notes(self) -> str:
        """The sources' notes: the shared note, or each different one, separated by " | "."""
        return " | ".join(dict.fromkeys(f.notes for f in self.findings if f.notes))

    @property
    def targets(self) -> list[str]:
        return list(dict.fromkeys(f.target for f in self.findings))

    @property
    def modules(self) -> list[str]:
        return list(dict.fromkeys(f.module for f in self.findings))

    @property
    def sources(self) -> list[tuple[int, str]]:
        """(job id, raw file) for each piece of evidence, once each."""
        return list(dict.fromkeys((f.job_id, f.raw_file) for f in self.findings if f.raw_file))

    @property
    def text(self) -> str:
        """Everything searchable in the issue."""
        return "\n".join(f"{f.title}\n{f.detail}\n{f.target}\n{f.notes}" for f in self.findings) + f"\n{self.title}\n{self.label}"


def identity(finding: Finding) -> str:
    """What stays the same when a tool reports the same thing again."""
    title = finding.title
    if finding.module == "testssl":          # "id: message"; numbers in the message are days left, key sizes...
        ident, colon, message = title.partition(": ")
        title = ident + colon + re.sub(r"\d+", "#", message)
    else:
        title = _COUNTS.sub("#", title)
    template = _NUCLEI_TEMPLATE.search(finding.detail or "") if finding.module.startswith("nuclei") else None
    cves = sorted({c.upper() for c in _CVE.findall(finding.detail or "")})
    return "\n".join([f"{finding.module}:{title}", finding.target.lower(), template[0] if template else "",
                      " ".join(cves)])


def _steady(detail: str) -> str:
    return _TIMES.sub("", _EXTRACTED.sub("", detail or ""))


def merge_findings(findings: list[Finding]) -> list[Issue]:
    """Group findings into issues, keeping the order of each issue's first finding."""
    addresses = {m[1].lower(): m[2].lower() for f in findings if (m := _NAMED.match(f.target))}
    issues: dict[tuple, Issue] = {}
    keys = [(f, issue_key(f)) for f in findings]
    # One run reporting two different things under one title (JoomScan lists two CVEs as "Core Security Bypass
    # Vulnerability") means the title and target don't tell them apart: the detail has to.
    said: dict[tuple, set[str]] = {}
    for f, recognised in keys:
        if not recognised:
            said.setdefault((f.job_id, identity(f)), set()).add(_steady(f.detail))
    shared = {name for (_, name), details in said.items() if len(details) > 1}
    for f, recognised in keys:
        if recognised:
            key, title = recognised
        else:
            key, title = identity(f), f.title
            if key in shared:
                key += "\n" + _steady(f.detail)
        place = _place(key, location(f), addresses)
        issue = issues.get((key, place))
        if issue is None:
            issue = issues[(key, place)] = Issue(key=key, title=title)
        issue.findings.append(f)
    for issue in issues.values():
        newest = max(issue.findings, key=lambda f: f.id or 0)
        if len(issue.findings) == 1 or not issue_key(newest):     # the tool's own title, with its latest count
            issue.title = newest.title
    return list(issues.values())


def single_issues(findings: list[Finding]) -> list[Issue]:
    """Every finding as its own issue (merging turned off)."""
    return [Issue(key=f"finding:{f.id}", title=f.title, findings=[f]) for f in findings]
