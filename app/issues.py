"""Issue numbers (RB-001) and what a new finding takes from the issue it belongs to.

Which findings make up an issue is worked out by app/merge.py. This module gives each issue a number that
stays with it: numbers are per engagement, handed out in order and never reused, so RB-007 in a report is the
same issue in every later export. The number, triage state, rating, notes and retest state are stored on each
finding. When a tool finds a known issue again, the new finding takes them from the issue, so it doesn't have to
be triaged twice.

"False positive" is the exception. It hides an issue from reports, and an issue can hold different weaknesses (a
cookie without HttpOnly, and the same cookie without Secure). So it's only taken by the same tool reporting the
same thing again. Anything else is new, which shows the issue as Mixed.
"""
from __future__ import annotations

import threading

from sqlmodel import Session, col, select

from app.db import log_activity
from app.merge import SEVERITY_RANK, Issue, identity, merge_findings
from app.models import Engagement, Finding

lock = threading.RLock()      # jobs that end together mustn't hand out the same number


def label(number: int | None) -> str:
    return f"RB-{number:03d}" if number else ""


def findings_of(session: Session, engagement_id: int) -> list[Finding]:
    """The engagement's findings, oldest first, each with its issue's number."""
    query = select(Finding).where(Finding.engagement_id == engagement_id).order_by(col(Finding.id))
    findings = list(session.exec(query))
    if any(f.issue_number is None for f in findings):      # made by an older RunBook
        attach(session, engagement_id)
        findings = list(session.exec(query))
    return findings


def attach(session: Session, engagement_id: int, new: list[Finding] | None = None) -> list[str]:
    """Number the issues that have no number yet. new: findings just saved by a job, which take the triage
    state, rating, notes and retest state of an issue they belong to. Returns the numbers of issues marked as
    false positives that now have a finding of a different kind, which needs triaging."""
    new_ids = {f.id for f in new or []}
    with lock:
        findings = list(session.exec(select(Finding).where(Finding.engagement_id == engagement_id)
                                     .order_by(col(Finding.id))))
        engagement = session.get(Engagement, engagement_id)
        if engagement is None or not findings:
            return []
        session.refresh(engagement)
        used: set[int] = set()
        unnumbered: list[Issue] = []
        known, back, reopened = [], [], []
        for issue in merge_findings(findings):
            numbers = {f.issue_number for f in issue.findings if f.issue_number} - used
            if numbers:
                used |= numbers
                _set_number(issue, min(numbers), keep=numbers)
            else:
                unnumbered.append(issue)
            old = [f for f in issue.findings if f.id not in new_ids]
            fresh = [f for f in issue.findings if f.id in new_ids]
            if old and fresh:
                hidden = all(f.triage == "false_positive" for f in old)
                _inherit(old, fresh)
                if hidden and any(f.triage == "new" for f in fresh):
                    reopened.append(issue)
                if any(f.retest == "fixed" for f in old):
                    for f in issue.findings:
                        f.retest = "present"
                    back.append(issue)
                elif fresh[0].triage != "new":
                    known.append(issue)
        unnumbered.sort(key=lambda i: (SEVERITY_RANK.get(i.severity, 9), i.title.lower(), i.findings[0].id))
        for issue in unnumbered:
            engagement.last_issue += 1
            _set_number(issue, engagement.last_issue)
        labels = [label(i.number) for i in known], [f"{label(i.number)} {i.title}" for i in back]
        again = [label(i.number) for i in reopened]
        session.add(engagement)
        session.add_all(findings)
        session.commit()
    job = f"Job #{new[0].job_id}" if new else ""
    if labels[0]:
        log_activity(session, engagement_id, "known issues found again",
                     f"{job} found {len(labels[0])} issue(s) you had already triaged, and kept your triage: "
                     + ", ".join(labels[0][:50]) + (" …" if len(labels[0]) > 50 else ""))
    if labels[1]:
        log_activity(session, engagement_id, "fixed issue found again",
                     f"{job} found issue(s) marked as fixed, now marked still present: {'; '.join(labels[1])}")
    if again:
        log_activity(session, engagement_id, "false positive has a new finding",
                     f"{job} added a different finding to issue(s) marked as false positives, so they need triaging "
                     f"again: {', '.join(again)}")
    return again


def _set_number(issue: Issue, number: int, keep: set[int] = frozenset()) -> None:
    for f in issue.findings:
        if f.issue_number not in keep:
            f.issue_number = number


def _inherit(old: list[Finding], fresh: list[Finding]) -> None:
    before = Issue(key="", title="", findings=old)
    ratings = [f.rating for f in old if f.rating]
    same = {identity(f): f.triage for f in old}      # the newest wins
    for f in fresh:
        if identity(f) in same:
            f.triage = same[identity(f)]
        elif before.triage not in ("mixed", "false_positive"):
            f.triage = before.triage
        if ratings:
            f.rating = min(ratings, key=lambda s: SEVERITY_RANK.get(s, 9))
        f.notes = f.notes or before.notes
        f.retest = old[-1].retest
