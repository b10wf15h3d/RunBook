"""Merging duplicate findings: the same issue from several tools (or runs) on one host and port."""
import re

import pytest
from fastapi.testclient import TestClient
from sqlmodel import select

from app.db import session_scope
from app.main import app
from app.merge import issue_key, merge_findings
from app.models import Finding
from test_app import make_engagement


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def F(module, title, target="https://portal.example.test", detail="", severity="unrated", **extra):
    return Finding(engagement_id=0, job_id=extra.pop("job_id", 1), module=module, title=title, target=target,
                   detail=detail, severity=severity, **extra)


HSTS = [
    F("shcheck", "Missing security header: Strict-Transport-Security", "https://portal.example.test/"),
    F("nuclei", "HTTP Missing Security Headers: strict-transport-security", "https://portal.example.test",
      "Template: http-missing-security-headers (strict-transport-security)\nMatched at: https://portal.example.test",
      "info"),
    F("nikto", "The site uses TLS and the Strict-Transport-Security HTTP header is not defined.",
      "portal.example.test:443"),
    F("testssl", "HSTS: not offered", "portal.example.test:443", severity="low"),
]


def test_rules_recognise_the_same_issue_from_each_tool():
    keys = {issue_key(f) for f in HSTS}
    assert keys == {("missing-header:strict-transport-security", "Missing security header: Strict-Transport-Security")}
    cases = {
        ("nikto", "/: The anti-clickjacking X-Frame-Options header is not present."): "missing-header:x-frame-options",
        ("nikto", "/: The X-Content-Type-Options header is not set. This could allow ..."):
            "missing-header:x-content-type-options",
        ("shcheck", "Information disclosure header: X-Powered-By: Express"): "disclosure-header:x-powered-by",
        ("nikto", "/: Retrieved x-powered-by header: PHP/7.4.3."): "disclosure-header:x-powered-by",
        ("testssl", "TLS1: offered (deprecated)"): "tls-legacy",
        ("testssl", "TLS1_1: offered (deprecated)"): "tls-legacy",
        ("testssl", "SSLv3: offered (NOT ok)"): "ssl-legacy",
        ("nmap", "TLS certificate expired (2024-01-01) (443/tcp)"): "cert-expired",
        ("testssl", "cert_expirationStatus: expired"): "cert-expired",
        ("nmap", "Git repository exposed over HTTP (.git) (443/tcp)"): "exposed-git",
        ("ffuf", "Potentially sensitive path: /.git/HEAD"): "exposed-git",
        ("feroxbuster", "Potentially sensitive path: /backup.zip"): "sensitive-path:/backup.zip",
        ("katana", "Potentially sensitive path: /backup.zip"): "sensitive-path:/backup.zip",
        ("nikto", "/icons/: Directory indexing found."): "directory-listing:/icons/",
        ("joomscan", "Directory listing enabled"): "directory-listing",
        ("nmap", "Anonymous FTP login allowed (21/tcp)"): "ftp-anonymous",
    }
    for (module, title), key in cases.items():
        assert issue_key(F(module, title))[0] == key, title
    nuclei_git = F("nuclei", "Git Configuration - Detect", detail="Template: git-config\nMatched at: x")
    assert issue_key(nuclei_git)[0] == "exposed-git"
    # Not issues the rules know: left to the "same tool, same title" rule
    for module, title in (("testssl", "TLS1: not offered"), ("testssl", "HSTS: 365 days"),
                          ("shcheck", "3 security header(s) present"), ("nikto", "/backup.zip: interesting")):
        assert issue_key(F(module, title)) is None, title


def test_merging_is_by_host_and_port():
    other_port = F("shcheck", "Missing security header: Strict-Transport-Security", "https://portal.example.test:8443")
    rerun = F("nuclei", "Git Configuration - Detect", "https://portal.example.test/.git/config",
              "Template: git-config", "medium", job_id=2)
    rerun2 = F("nuclei", "Git Configuration - Detect", "https://portal.example.test/.git/config",
               "Template: git-config", "medium", job_id=3)
    other = F("shcheck", "3 security header(s) present", severity="info")
    # Same tool and title, different detail: two vulnerabilities, not a repeat
    cve1 = F("joomscan", "Joomla! Core Security Bypass Vulnerability", detail="CVE : CVE-2015-7859")
    cve2 = F("joomscan", "Joomla! Core Security Bypass Vulnerability", detail="CVE : CVE-2016-9081")
    findings = HSTS + [other_port, rerun, rerun2, other, cve1, cve2]
    for n, f in enumerate(findings, 1):
        f.id = n
    issues = merge_findings(findings)
    assert [len(i.findings) for i in issues] == [4, 1, 2, 1, 1, 1]
    hsts = issues[0]
    assert hsts.title == "Missing security header: Strict-Transport-Security"
    assert hsts.severity == "low"            # the highest any tool gave it
    assert hsts.modules == ["shcheck", "nuclei", "nikto", "testssl"]
    assert issues[1].title == other_port.title   # alone: keeps the tool's own title
    # A false positive doesn't raise the merged severity
    HSTS[3].triage = "false_positive"
    try:
        assert hsts.severity == "unrated"
    finally:
        HSTS[3].triage = "new"


@pytest.fixture(scope="module")
def merged(client):
    eid = make_engagement(client, name="Merge test", scope="portal.example.test")
    with session_scope() as session:
        for f in HSTS + [F("shcheck", "Missing security header: Strict-Transport-Security",
                           "https://portal.example.test:8443", job_id=2)]:
            session.add(Finding(**{**f.model_dump(exclude={"id"}), "engagement_id": eid}))
        session.commit()
    return eid


def ids_of(eid):
    with session_scope() as session:
        return list(session.exec(select(Finding.id).where(Finding.engagement_id == eid).order_by(Finding.id)))


def test_findings_tab_merges_by_default(client, merged):
    page = client.get(f"/engagements/{merged}/findings", params={"sev": "critical,high,medium,low,unrated,info"}).text
    assert "Showing 2 of 2 issues (5 findings, 3 merged as duplicates)" in page
    assert ">4 sources</span>" in page and 'class="issue merged"' in page
    ids = ",".join(map(str, ids_of(merged)[:4]))
    assert f'class="pick" value="{ids}"' in page and f'data-ids="{ids}"' in page
    for tool in ("shcheck", "Nuclei", "Nikto", "testssl.sh"):
        assert tool in page
    flat = client.get(f"/engagements/{merged}/findings",
                      params={"sev": "critical,high,medium,low,unrated,info", "merge": "0"}).text
    assert "Showing 5 of 5" in flat and "sources</span>" not in flat


def test_triage_and_notes_on_a_merged_issue_apply_to_every_source(client, merged):
    ids = ids_of(merged)[:4]
    res = client.post(f"/engagements/{merged}/findings/bulk",
                      data={"ids": ",".join(map(str, ids)), "triage": "confirmed", "notes": "Seen in Burp too"})
    assert res.json() == {"ok": True, "changed": 4, "rated": 0, "noted": 4}
    with session_scope() as session:
        rows = list(session.exec(select(Finding).where(Finding.engagement_id == merged)))
    assert {(f.triage, f.notes) for f in rows if f.id in ids} == {("confirmed", "Seen in Burp too")}
    assert [f.triage for f in rows if f.id not in ids] == ["new"]
    log = client.get(f"/engagements/{merged}/activity").text
    assert "Notes set on 4 finding(s)" in log
    # Mixed triage shows as Mixed until it's set
    client.post(f"/findings/{ids[0]}", data={"triage": "needs_manual"})
    page = client.get(f"/engagements/{merged}/findings", params={"sev": "critical,high,medium,low,unrated,info"}).text
    assert '<option value="" selected disabled>Mixed</option>' in page
    # A triage filter matches a merged issue when any of its sources has that state
    filtered = client.get(f"/engagements/{merged}/findings",
                          params={"sev": "critical,high,medium,low,unrated,info", "triage": "needs_manual"}).text
    assert "Showing 1 of 2" in filtered
    assert client.post(f"/engagements/{merged}/findings/bulk", data={"ids": str(ids[0])}).status_code == 400


def test_your_rating_wins_over_every_tool():
    issue = merge_findings([F("shcheck", "Missing security header: Strict-Transport-Security", rating="medium"),
                            F("testssl", "HSTS: not offered", severity="low")])[0]
    assert (issue.severity, issue.tool_severity) == ("medium", "low")
    # A later run adds a source with the tool's own rating: yours still applies, even when it's lower
    issue.findings.append(F("testssl", "HSTS: not offered", severity="critical", job_id=9))
    assert (issue.severity, issue.tool_severity) == ("medium", "critical")
    issue.findings[0].triage = "false_positive"            # a false positive's rating doesn't count
    assert issue.severity == "critical"


def test_copy_as_markdown(client, merged):
    ids = ids_of(merged)[:4]
    md = client.get(f"/engagements/{merged}/findings.md", params={"ids": str(ids[1])}).text
    assert md.startswith("### RB-")
    assert "Missing security header: Strict-Transport-Security" in md
    assert re.search(r"Found by:\*\* shcheck \(job #1\), Nuclei \(job #1\), Nikto \(job #1\), testssl.sh \(job #1\)", md)
    other = make_engagement(client, name="Not yours")
    assert client.get(f"/engagements/{other}/findings.md", params={"ids": str(ids[0])}).status_code == 404
