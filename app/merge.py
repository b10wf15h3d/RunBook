"""Merging duplicate findings: the same issue reported by several tools, or by several runs of one tool,
on the same host and port, shown as one issue with a link to each source.

Findings themselves are never changed or deleted: merging only decides how they're grouped on the
Findings tab and in exports. Each source keeps its own evidence link, triage state and notes, and
setting the triage state of a merged issue sets it on every finding in it.

Two findings are merged when they're about the same host and port and either
- a rule below recognises both as the same issue (e.g. "missing HSTS" from shcheck, Nuclei, Nikto
  and testssl.sh, or a cookie without its security flags from Web checks and Nikto), or
- they come from the same tool with the same title and detail (the same finding from a re-run).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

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
_NIKTO_DISCLOSURE = re.compile(r"retrieved (x-powered-by|x-aspnet-version|x-aspnetmvc-version) header", re.I)
_NUCLEI_TEMPLATE = re.compile(r"^Template: (\S+)(?: \(([^)]*)\))?", re.M)
_SENSITIVE = re.compile(r"^Potentially sensitive path: (\S+)")
_WEBCHECK_COOKIE = re.compile(r"^(?:Session cookie|Cookie) without [A-Za-z, ]+: (\S+)$")
_NIKTO_COOKIE = re.compile(r"\bcookie (\S+) created without the (?:httponly|secure) flag", re.I)


def _header(name: str) -> str:
    return HEADER_LABELS.get(name.lower(), name)


def _missing(header: str) -> tuple[str, str]:
    return f"missing-header:{header.lower()}", f"Missing security header: {_header(header)}"


def issue_key(finding: Finding) -> tuple[str, str] | None:
    """(key, title) of the issue a finding is about, if a rule recognises it. Findings from different
    tools with the same key, on the same host and port, are the same issue."""
    module, title = finding.module, finding.title
    low = title.lower()
    template, matcher = "", ""
    if module == "nuclei":
        match = _NUCLEI_TEMPLATE.search(finding.detail or "")
        if match:
            template, matcher = match[1].lower(), (match[2] or "").lower()

    # Missing security headers
    if module == "shcheck" and title.startswith("Missing security header: "):
        return _missing(title.split(": ", 1)[1].strip())
    if template == "http-missing-security-headers" and matcher:
        return _missing(matcher)
    if module == "nikto":
        match = _NIKTO_MISSING.search(title)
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
            or (template.startswith("git-") or template in ("exposed-git", "git-config"))
            or (sensitive and "/.git" in sensitive[1])):
        return "exposed-git", "Git repository exposed"
    if sensitive:
        return f"sensitive-path:{sensitive[1]}", f"Potentially sensitive path: {sensitive[1]}"
    if ((module == "nikto" and "directory indexing found" in low)
            or "directory-listing" in template or "dir-listing" in template
            or (module == "joomscan" and title == "Directory listing enabled")
            or (module == "wpscan" and low.startswith("upload directory has listing enabled"))):
        return "directory-listing", "Directory listing enabled"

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
    if (module == "nmap" and title.startswith("Anonymous FTP login allowed")) or template == "ftp-anonymous-login":
        return "ftp-anonymous", "Anonymous FTP login allowed"
    return None


def location(finding: Finding) -> tuple[str, int | None]:
    """(host, port) a finding is about. Findings are only merged with others at the same place."""
    from app.views import finding_port   # app.views imports this module
    host, port, _ = finding_port(finding)
    return host.lower(), port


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
        return "\n".join(f"{f.title}\n{f.detail}\n{f.target}\n{f.notes}" for f in self.findings) + "\n" + self.title


def merge_findings(findings: list[Finding]) -> list[Issue]:
    """Group findings into issues, keeping the order of each issue's first finding."""
    issues: dict[tuple, Issue] = {}
    for f in findings:
        recognised = issue_key(f)
        # Otherwise only an exact repeat merges: same tool, title and detail (e.g. a re-run). Different
        # findings can share a title (JoomScan lists two CVEs as "Core Security Bypass Vulnerability").
        key, title = recognised if recognised else (f"{f.module}:{f.title}\n{f.detail}", f.title)
        place = location(f)
        issue = issues.get((key, place))
        if issue is None:
            issue = issues[(key, place)] = Issue(key=key, title=title)
        issue.findings.append(f)
    for issue in issues.values():
        if len(issue.findings) == 1:          # nothing merged: keep the tool's own title
            issue.title = issue.findings[0].title
    return list(issues.values())


def single_issues(findings: list[Finding]) -> list[Issue]:
    """Every finding as its own issue (merging turned off)."""
    return [Issue(key=f"finding:{f.id}", title=f.title, findings=[f]) for f in findings]
