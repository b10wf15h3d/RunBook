"""A re-run is the same issue, the Markdown export can't be turned into markup, evidence files can't run
script, and passwordless nmap is only added to the sudo rule when asked for."""
import json
import re
import subprocess
from pathlib import Path

import pytest

from app.db import session_scope
from app.export import issue_markdown
from app.merge import merge_findings
from app.models import Finding, Job
from tests.test_app import client, make_engagement, wait_for  # noqa: F401

ROOT = Path(__file__).resolve().parent.parent


def F(module, title, target="https://portal.example.test", detail="", job_id=1, **extra):
    return Finding(engagement_id=0, job_id=job_id, module=module, title=title, target=target, detail=detail,
                   severity="unrated", **extra)


def nuclei(token, job_id, url="https://portal.example.test/x", template="exposed-token"):
    return F("nuclei", "Exposed token", url, f"Template: {template}\nMatched at: {url}\nExtracted: {token}", job_id)


# --- the same issue from run to run ---------------------------------------------------

def test_a_new_extracted_value_is_not_a_new_issue():
    assert len(merge_findings([nuclei("a81f3c", 1), nuclei("9b2e77", 2)])) == 1


@pytest.mark.parametrize("module, title, detail", [
    ("mongodb", "MongoDB: unauthenticated database access", "name = app\ntotalSize = {}"),
    ("ssh-audit", "ssh-audit FAIL: using weak cipher", "{} algorithm(s) offered by the server"),
])
def test_changed_values_in_the_detail_are_not_a_new_issue(module, title, detail):
    runs = [F(module, title, detail=detail.format(n), job_id=n) for n in (3, 8)]
    assert len(merge_findings(runs)) == 1


def test_a_changed_count_in_the_title_is_not_a_new_issue_and_shows_the_latest():
    runs = [F("tftp", "TFTP files readable: 3", "127.0.0.1:69", job_id=1, id=1),
            F("tftp", "TFTP files readable: 4", "127.0.0.1:69", job_id=2, id=2)]
    issues = merge_findings(runs)
    assert len(issues) == 1 and issues[0].title == "TFTP files readable: 4"


def test_different_things_stay_apart():
    assert len(merge_findings([nuclei("a", 1), nuclei("a", 2, url="https://portal.example.test/y")])) == 2
    assert len(merge_findings([nuclei("a", 1), nuclei("a", 2, template="other-token")])) == 2
    cves = [F("wpscan", "Cross-Site Scripting", detail=f"CVE: CVE-2024-{n}", job_id=n) for n in (1111, 2222)]
    assert len(merge_findings(cves)) == 2
    # Two in one run under one title are two things, and stay two when a later run finds them again.
    pair = [F("joomscan", "Core Security Bypass Vulnerability", detail=d, job_id=j)
            for j in (1, 2) for d in ("affects 3.0", "affects 4.0")]
    assert [len(i.findings) for i in merge_findings(pair)] == [2, 2]


def test_a_retest_updates_the_issue_marked_fixed(client, monkeypatch, tmp_path):
    eid = make_engagement(client, name="Retest", scope="https://portal.example.test")

    def scan(token):
        line = {"template-id": "exposed-token", "info": {"name": "Exposed token", "severity": "high"},
                "matched-at": "https://portal.example.test/x", "extracted-results": [token]}
        fixture = tmp_path / f"{token}.jsonl"
        fixture.write_text(json.dumps(line) + "\n")
        monkeypatch.setenv("FAKE_NUCLEI_FIXTURE", str(fixture))
        job = client.post(f"/engagements/{eid}/modules/nuclei/run",
                          data={"target": "https://portal.example.test"}).json()["job_id"]
        assert wait_for(client, job) == "finished"
        with session_scope() as session:
            from sqlmodel import select
            return session.exec(select(Finding).where(Finding.job_id == job)).one()

    first = scan("a81f3c")
    with session_scope() as session:
        row = session.get(Finding, first.id)
        row.triage, row.retest = "confirmed", "fixed"
        session.add(row)
        session.commit()
    again = scan("9b2e77")
    assert again.issue_number == first.issue_number
    assert (again.triage, again.retest) == ("confirmed", "present")


# --- Markdown export ------------------------------------------------------------------

def test_hostile_text_is_not_markup_in_the_export():
    hostile = '<img src=x onerror=alert(1)> ![logo](http://evil.test/p.png) [click](javascript:alert(1))'
    finding = F("nikto", hostile, "https://portal.example.test/`<b>`", "CVE: CVE-2024-0001 <script>",
                notes=f"# heading\n{hostile}", id=1, issue_number=1)
    jobs = {1: Job(id=1, engagement_id=0, module="nikto", target="x", folder="")}
    markdown = issue_markdown(merge_findings([finding])[0], jobs, "RB-001")
    outside = markdown.split("**Evidence**")[0] + "\n".join(
        line for line in markdown.split("**Evidence**")[1].splitlines() if line.startswith("Nikto, job"))
    live = re.sub(r"\\.", "", outside)                        # drop escaped characters
    live = re.sub(r"(`+)(?: ?).*?(?<!`)\1(?!`)", "", live)        # and inline code
    assert "<" not in live and "![" not in live and "](" not in live, live
    assert len([line for line in live.splitlines() if line.startswith("#")]) == 1, "only the issue's own heading"
    assert "heading" in outside


# --- evidence files -------------------------------------------------------------------

def test_evidence_files_cannot_run_script(client):
    eid = make_engagement(client, name="Hostile evidence")
    job = client.post(f"/engagements/{eid}/modules/whatweb/run",
                      data={"target": "https://portal.example.test"}).json()["job_id"]
    wait_for(client, job)
    with session_scope() as session:
        folder = Path(session.get(Job, job).folder)
    script = "<script>alert(1)</script>"
    for name, content in (("page.html", script), ("logo.svg", f'<svg xmlns="http://www.w3.org/2000/svg">{script}</svg>'),
                          ("app.js", "alert(1)"), ("notes.txt", script)):
        (folder / name).write_text(content)
    replies = {name: client.get(f"/jobs/{job}/files/{name}") for name in ("page.html", "logo.svg", "app.js", "notes.txt")}
    for name, reply in replies.items():
        assert reply.headers["content-security-policy"].startswith("sandbox; default-src 'none'"), name
        assert reply.headers["x-content-type-options"] == "nosniff", name
    assert replies["page.html"].headers["content-disposition"].startswith("attachment")
    assert replies["app.js"].headers["content-type"].startswith("text/plain")
    assert replies["notes.txt"].headers["content-type"].startswith("text/plain")
    assert "content-disposition" not in replies["logo.svg"].headers     # still shown as a picture


# --- the sudo rule ----------------------------------------------------------------------

def sudo_step(tmp_path, *options, existing=None, answers=None):
    """Run setup.sh's sudo rule step with stand-ins for sudo. Returns (the rule or None, output)."""
    setup = (ROOT / "setup.sh").read_text()
    step = setup[setup.index("# --- 5. Optional sudo rule"):]
    step = step[:step.index("\n# --- ", 10)]
    rule = tmp_path / "rule"
    if existing is not None:
        rule.write_text(existing)
    step = step.replace("RULE=/etc/sudoers.d/runbook-installs", f"RULE={rule}")
    if answers is not None:
        step = step.replace("[[ -t 0 ]]", "true")      # as if a person were typing
    head = setup[:setup.index("# --- output helpers")].replace('cd "$(dirname "$0")"', "")
    helpers = setup[setup.index("# --- output helpers"):setup.index("confirm() {")]
    stubs = ('sudo() { case $1 in cat) command cat "$2" ;; visudo) return 0 ;;\n'
             '         install) cp "${@: -2:1}" "${@: -1}" ;; *) return 1 ;; esac; }\n'
             'NMAP_CMD=/usr/bin/nmap; NMAP_BIN=/usr/bin/nmap; SETCAP=/usr/sbin/setcap; CAPS="cap_net_raw,cap_net_admin+eip"\n')
    script = tmp_path / "step.sh"
    script.write_text(head + helpers + stubs + step)
    done = subprocess.run(["bash", str(script), *options], input=answers or "", capture_output=True, text=True,
                          timeout=30)
    assert done.returncode == 0, done.stderr
    return (rule.read_text() if rule.exists() else None), done.stdout


def has_nmap(rule):
    return any(part.strip() in ("/usr/bin/nmap",) for part in rule.split("NOPASSWD:")[1].split(","))


def test_the_sudo_rule_leaves_nmap_out_unless_asked(tmp_path):
    rule, _ = sudo_step(tmp_path, "--sudo-rule")
    assert rule and "apt-get update" in rule and not has_nmap(rule)


def test_passwordless_nmap_has_its_own_option(tmp_path):
    rule, _ = sudo_step(tmp_path, "--sudo-nmap")
    assert has_nmap(rule)


def test_the_two_questions_are_separate_and_say_what_nmap_means(tmp_path):
    rule, out = sudo_step(tmp_path, answers="y\n\n")
    assert rule and not has_nmap(rule) and "full root access" in out
    rule, _ = sudo_step(tmp_path, existing="", answers="y\ny\n")
    assert has_nmap(rule)


def test_nmap_in_an_older_rule_is_pointed_out_and_can_be_removed(tmp_path):
    old, _ = sudo_step(tmp_path, "--sudo-nmap")
    kept, out = sudo_step(tmp_path, existing=old)
    assert has_nmap(kept) and "amounts to full root" in out
    removed, out = sudo_step(tmp_path, "--sudo-rule", existing=old)
    assert not has_nmap(removed) and "taken out" in out
