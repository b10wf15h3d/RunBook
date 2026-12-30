"""Issue numbers (RB-001) and what a new finding takes from the issue it belongs to.

Which findings make up an issue is worked out by app/merge.py. This module gives each issue a number that
stays with it: numbers are per engagement, handed out in order and never reused, so RB-007 in a report is the
same issue in every later export. The number, triage state, rating, notes and retest state are stored on each
finding. When a tool finds a known issue again, the new finding takes them from the issue, so it doesn't have to
be triaged twice.
"""
from __future__ import annotations

import threading

from sqlmodel import Session, col, select

from app.db import log_activity
from app.merge import SEVERITY_RANK, Issue, merge_findings
from app.models import Engagement, Finding

_lock = threading.Lock()      # jobs that end together mustn't hand out the same number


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


def attach(session: Session, engagement_id: int, new: list[Finding] | None = None) -> None:
    """Number the issues that have no number yet. new: findings just saved by a job, which take the triage
    state, rating, notes and retest state of an issue they belong to."""
    new_ids = {f.id for f in new or []}
    with _lock:
        findings = list(session.exec(select(Finding).where(Finding.engagement_id == engagement_id)
                                     .order_by(col(Finding.id))))
        engagement = session.get(Engagement, engagement_id)
        if engagement is None or not findings:
            return
        session.refresh(engagement)
        used: set[int] = set()
        unnumbered: list[Issue] = []
        known, back = [], []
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
                _inherit(old, fresh)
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


def _set_number(issue: Issue, number: int, keep: set[int] = frozenset()) -> None:
    for f in issue.findings:
        if f.issue_number not in keep:
            f.issue_number = number


def _inherit(old: list[Finding], fresh: list[Finding]) -> None:
    before = Issue(key="", title="", findings=old)
    ratings = [f.rating for f in old if f.rating]
    for f in fresh:
        if before.triage != "mixed":
            f.triage = before.triage
        if ratings:
            f.rating = min(ratings, key=lambda s: SEVERITY_RANK.get(s, 9))
        f.notes = f.notes or before.notes
        f.retest = old[-1].retest
