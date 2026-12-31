"""Exporting an engagement: findings as CSV, JSON and Markdown, and a zip of everything with a SHA-256
manifest. Exports always merge duplicate findings (see app/merge.py), and keep every source."""
from __future__ import annotations

import csv
import errno
import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import time
import zipfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from sqlmodel import Session, col, select

from app.config import settings
from app.core import ENGAGEMENT_TYPES, command_text, engagement_type, scope_entries, slugify
from app.issues import findings_of
from app.merge import Issue, merge_findings
from app.models import Activity, Engagement, Finding, Job
from app.registry import get_module

SEVERITY_ORDER = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "unrated", "info"))}
TRIAGE = {"new": "New", "confirmed": "Confirmed", "false_positive": "False positive",
          "needs_manual": "Needs manual check", "mixed": "Mixed"}
RETEST = {"": "Not retested", "fixed": "Fixed", "present": "Still present"}
JOB_FOLDER = re.compile(r"\d{4}-\d{2}-\d{2}_\d{6}_job\d+")


def tool_name(module_id: str) -> str:
    module = get_module(module_id)
    return module.name if module else module_id


def evidence_path(job: Job | None, raw_file: str = "") -> str:
    """Where a job's evidence (or one of its files) is inside the export zip."""
    if not job or not job.folder:
        return ""
    base = f"evidence/{job.module}/{Path(job.folder).name}"
    return f"{base}/{raw_file}" if raw_file else base


def engagement_issues(session: Session, engagement: Engagement) -> tuple[list[Issue], dict[int, Job]]:
    findings = findings_of(session, engagement.id)
    jobs = {j.id: j for j in session.exec(select(Job).where(Job.engagement_id == engagement.id))}
    issues = merge_findings(findings)
    issues.sort(key=lambda i: (SEVERITY_ORDER.get(i.severity, 9), i.title.lower(), i.findings[0].id))
    return issues, jobs


def _finding_dict(f: Finding, jobs: dict[int, Job]) -> dict:
    return {"finding_id": f.id, "severity": f.rated_severity, "tool_severity": f.severity, "title": f.title,
            "target": f.target, "tool": tool_name(f.module),
            "module": f.module, "job_id": f.job_id, "triage": f.triage, "notes": f.notes, "raw_file": f.raw_file,
            "evidence_path": evidence_path(jobs.get(f.job_id), f.raw_file), "created_at": f.created_at.isoformat(),
            "detail": f.detail}


def findings_json(session: Session, engagement: Engagement) -> dict:
    issues, jobs = engagement_issues(session, engagement)
    return {
        "engagement": engagement_info(session, engagement),
        "exported_at": datetime.now().isoformat(timespec="seconds"),
        "issues": [{
            "issue_id": i.label, "title": i.title, "severity": i.severity, "tool_severity": i.tool_severity,
            "triage": i.triage, "retest": i.retest,
            "targets": i.targets, "tools": [tool_name(m) for m in i.modules], "notes": i.notes,
            "findings": [_finding_dict(f, jobs) for f in i.findings],
        } for i in issues],
    }


def _plain(cell: str) -> str:
    """A cell a spreadsheet shows as text. They run one starting with = + - or @ as a formula, some of them after
    leading spaces, tabs or line breaks; tool output is untrusted."""
    risky = cell.lstrip()[:1] in ("=", "+", "-", "@") or cell[:1] in ("\t", "\r", "\n")
    return "'" + cell if risky and cell else cell


def _csv(rows: list[list]) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    for row in rows:
        writer.writerow([_plain(c) if isinstance(c, str) else c for c in row])
    return out.getvalue()


def issues_csv(session: Session, engagement: Engagement) -> str:
    """One row per issue (duplicates merged)."""
    issues, jobs = engagement_issues(session, engagement)
    rows = [["issue_id", "severity", "title", "triage", "targets", "tools", "finding_ids", "notes", "evidence",
             "tool_severity", "retest"]]
    for i in issues:
        rows.append([i.label, i.severity, i.title, TRIAGE.get(i.triage, i.triage), "\n".join(i.targets),
                     ", ".join(tool_name(m) for m in i.modules), ", ".join(str(x) for x in i.ids), i.notes,
                     "\n".join(evidence_path(jobs.get(j), raw) for j, raw in i.sources), i.tool_severity,
                     RETEST[i.retest]])
    return _csv(rows)


def findings_csv(session: Session, engagement: Engagement) -> str:
    """One row per finding, with the issue it's merged into."""
    issues, jobs = engagement_issues(session, engagement)
    rows = [["issue_id", "issue_title", "issue_severity", "finding_id", "severity", "title", "target", "tool", "job_id",
             "triage", "notes", "raw_file", "evidence_path", "created_at", "detail", "tool_severity", "retest"]]
    for i in issues:
        for f in i.findings:
            d = _finding_dict(f, jobs)
            rows.append([i.label, i.title, i.severity, f.id, f.rated_severity, f.title, f.target, d["tool"], f.job_id,
                         TRIAGE.get(f.triage, f.triage), f.notes, f.raw_file, d["evidence_path"], d["created_at"],
                         f.detail, f.severity, RETEST.get(f.retest, f.retest)])
    return _csv(rows)


def _fence(text: str) -> str:
    """A code fence longer than any run of backticks in the text, so tool output can't break out of it."""
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


_URL = re.compile(r"(https?://[^\s<>\[\]()`|!\\]+)")
_MARKUP = re.compile(r"([\\`*_\[\]<>!|#~])")


def _inline(text: str) -> str:
    """Text from a tool or a note, on one line, shown as written: no HTML, links, images or headings.
    Plain URLs are left alone, so they can still be followed."""
    parts = _URL.split(" ".join(text.split()))
    return "".join(part if i % 2 else _MARKUP.sub(r"\\\1", part) for i, part in enumerate(parts))


def _code(text: str) -> str:
    """Text as inline code, which backticks of its own can't end early."""
    text = " ".join(text.split())
    ticks = "`" * (max((len(m) for m in re.findall(r"`+", text)), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def issue_markdown(issue: Issue, jobs: dict[int, Job], label: str = "") -> str:
    """One issue as Markdown, for pasting into a report."""
    lines = [f"### {label + ': ' if label else ''}{_inline(issue.title)}", ""]
    lines.append(f"- **Severity:** {issue.severity.capitalize()}")
    lines.append(f"- **Triage:** {TRIAGE.get(issue.triage, issue.triage)}")
    if issue.retest:
        lines.append(f"- **Retest:** {RETEST[issue.retest]}")
    lines.append("- **Affected:** " + ", ".join(_code(t) for t in issue.targets))
    lines.append("- **Found by:** " + ", ".join(f"{tool_name(f.module)} (job #{f.job_id})" for f in issue.findings))
    refs = []
    for f in issue.findings:
        for line in (f.detail or "").splitlines():
            # Labelled lines with a value, e.g. "CVE: CVE-2023-44487" (not a bare "References:" heading)
            if re.match(r"\s*(CVE|CWE|CVSS|Reference|WPScan|EDB)\b[^:]*:\s*\S", line, re.I):
                refs.append(line.strip())
    if refs:
        lines.append("- **References:** " + "; ".join(_inline(r) for r in dict.fromkeys(refs)))
    if issue.notes:
        lines += ["", f"**Notes:** {_inline(issue.notes)}"]
    lines += ["", "**Evidence**", ""]
    for f in issue.findings:
        where = evidence_path(jobs.get(f.job_id), f.raw_file)
        lines.append(f"{tool_name(f.module)}, job #{f.job_id}: {_inline(f.title)}" + (f" ({_code(where)})" if where else ""))
        body = f"{f.target}\n{f.detail}".strip()
        fence = _fence(body)
        lines += ["", fence, body, fence, ""]
    return "\n".join(lines).rstrip() + "\n"


def _group_markdown(issues: list[Issue], jobs: dict[int, Job]) -> str:
    """One kind of issue wherever it was found."""
    if len(issues) == 1:
        return issue_markdown(issues[0], jobs, issues[0].label)
    def cell(targets: list[str]) -> str:
        return ", ".join(_code(t) for t in targets).replace("|", "\\|")
    lines = [f"### {_inline(issues[0].group[1])}", "", f"Affects {len(issues)} places.", "",
             "| ID | Affected | Severity | Triage | Retest | Found by | Notes |", "|---|---|---|---|---|---|---|"]
    for i in issues:
        found = ", ".join(dict.fromkeys(f"{tool_name(f.module)} (job #{f.job_id})" for f in i.findings))
        lines.append("| " + " | ".join([i.label, cell(i.targets), i.severity.capitalize(),
                                         TRIAGE.get(i.triage, i.triage), RETEST[i.retest], found, _inline(i.notes)]) + " |")
    first = issues[0].findings[0]
    body = f"{first.target}\n{first.detail}".strip()
    fence = _fence(body)
    lines += ["", f"**Evidence** ({issues[0].label}; the zip has the rest)", "", fence, body, fence, ""]
    return "\n".join(lines).rstrip() + "\n"


def findings_markdown(session: Session, engagement: Engagement, ids: set[int] | None = None,
                      include_info: bool = False, by_issue: bool = False) -> str:
    """The engagement's issues as Markdown. With ids: just the issues containing those findings.
    Without: every issue except false positives (and info, unless include_info). by_issue: one section for each
    kind of issue, with a table of the places it affects, instead of one for each place."""
    issues, jobs = engagement_issues(session, engagement)
    if ids is not None:
        chosen = [i for i in issues if ids & set(i.ids)]
        return "\n".join(issue_markdown(i, jobs, i.label) for i in chosen)
    chosen = [i for i in issues
              if i.triage != "false_positive" and (include_info or i.severity != "info")]
    head = [f"# Findings: {_inline(engagement.name)}" + (f" ({_inline(engagement.client)})" if engagement.client else ""), "",
            f"Exported from RunBook on {datetime.now():%Y-%m-%d %H:%M}. {len(chosen)} issue(s); false positives "
            + ("" if include_info else "and info ") + "left out. Duplicates reported by several tools are merged, "
            "with each source listed.", ""]
    if by_issue:
        groups: dict[str, list[Issue]] = {}
        for i in chosen:
            groups.setdefault(i.group[0], []).append(i)
        return "\n".join(head) + "\n" + "\n".join(_group_markdown(g, jobs) for g in groups.values())
    return "\n".join(head) + "\n" + "\n".join(issue_markdown(i, jobs, i.label) for i in chosen)


def engagement_info(session: Session, engagement: Engagement) -> dict:
    return {
        "id": engagement.id, "name": engagement.name, "client": engagement.client,
        "type": ENGAGEMENT_TYPES[engagement_type(engagement)], "start_date": engagement.start_date.isoformat(),
        "end_date": engagement.end_date.isoformat(), "proxy": engagement.proxy, "notes": engagement.notes,
        "scope": [{"value": e.value} for e in scope_entries(session, engagement.id)],
    }


@dataclass
class ExportResult:
    path: Path
    filename: str
    files: int
    manifest_sha256: str


class _Writer:
    """Writes files into the zip and records each one's SHA-256 for the manifest."""

    def __init__(self, zf: zipfile.ZipFile) -> None:
        self.zf = zf
        self.hashes: list[tuple[str, str]] = []

    def text(self, name: str, content: str) -> None:
        data = content.encode("utf-8")
        self.zf.writestr(name, data)
        self.hashes.append((hashlib.sha256(data).hexdigest(), name))

    def file(self, name: str, path: Path) -> None:
        digest = hashlib.sha256()
        info = zipfile.ZipInfo.from_file(path, name)
        info.compress_type = zipfile.ZIP_DEFLATED
        with path.open("rb") as src, self.zf.open(info, "w", force_zip64=True) as dst:
            for chunk in iter(lambda: src.read(1 << 20), b""):
                _check_space(Path(self.zf.filename).parent)
                digest.update(chunk)
                dst.write(chunk)
        self.hashes.append((digest.hexdigest(), name))


class NotEnoughSpace(Exception):
    """The disk hasn't room for the export."""


KEEP_FREE = 200 * 1024 * 1024      # the database is on the same disk, and scans need room for their evidence
_PREFIX = ".runbook-export-"


def _check_space(folder: Path) -> None:
    free = shutil.disk_usage(folder).free
    if free < KEEP_FREE:
        raise NotEnoughSpace(f"The export needs more space than is free on the disk that holds {folder}: "
                             f"{free // (1024 * 1024)} MB is left, and {KEEP_FREE // (1024 * 1024)} MB is kept free")


def _temporary_file() -> Path:
    """Beside the database rather than in /tmp, which is often kept in memory and too small for evidence. Files left
    by an export that was cut off are removed."""
    folder = settings.database.parent
    for old in folder.glob(f"{_PREFIX}*.zip"):
        if time.time() - old.stat().st_mtime > 24 * 3600:
            old.unlink(missing_ok=True)
    _check_space(folder)
    fd, name = tempfile.mkstemp(prefix=_PREFIX, suffix=".zip", dir=folder)
    os.close(fd)
    return Path(name)


def build_zip(session: Session, engagement: Engagement, include_evidence: bool = True) -> ExportResult:
    """Write the export zip to a temporary file. The caller sends it and deletes it."""
    jobs = list(session.exec(select(Job).where(Job.engagement_id == engagement.id).order_by(col(Job.id))))
    activity = list(session.exec(select(Activity).where(Activity.engagement_id == engagement.id)
                                 .order_by(col(Activity.id))))
    now = datetime.now()
    filename = f"{slugify(engagement.name)}-{engagement.id}-export-{now:%Y%m%d-%H%M%S}.zip"
    path = _temporary_file()
    skipped: list[str] = []
    try:
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            w = _Writer(zf)
            active = [j for j in jobs if j.status in ("queued", "running")]
            readme = [
                f"RunBook export: {engagement.name}" + (f" ({engagement.client})" if engagement.client else ""),
                f"Exported {now:%Y-%m-%d %H:%M:%S} (local time on the RunBook machine).", "",
                "engagement.json        the engagement, its dates and scope",
                "findings/issues.csv    one row per issue; duplicates from several tools or runs are merged",
                "findings/findings.csv  one row per finding, with the issue it's merged into",
                "findings/findings.json issues with every source finding",
                "findings/findings.md   issues as Markdown, for a report (false positives and info left out)",
                "                       severity is your rating where you set one; tool_severity is the tool's own",
                "jobs.csv               every job: tool, target, command, status and evidence folder",
                "activity.csv           the engagement's activity log",
                ("evidence/<tool>/<job>/ each job's raw evidence, unmodified" if include_evidence else
                 "Raw evidence files were left out of this export."),
                "SHA256SUMS             SHA-256 of every other file here. Check with: sha256sum -c SHA256SUMS",
            ]
            if active:
                readme += ["", "Jobs still queued or running at export time (their evidence may be incomplete): "
                           + ", ".join(f"#{j.id}" for j in active)]
            authed = [j for j in jobs if j.auth_name]
            if authed:
                readme += ["", "Authenticated jobs: " + ", ".join(f"#{j.id} ({j.auth_name})" for j in authed) + ".",
                           "RunBook writes session values as placeholders such as «Name: Cookie» in commands, "
                           "stdout.log and findings, but tools' own output files are kept as the tools wrote them"
                           + (", so evidence from these jobs may contain session cookies or tokens. Treat this "
                              "export as sensitive." if include_evidence else ".")]
            expired = [j for j in jobs if j.session_failed_at]
            if expired:
                readme += ["Jobs whose session expired while they ran (later results may be unauthenticated): "
                           + ", ".join(f"#{j.id}" for j in expired) + "."]
            w.text("README.txt", "\n".join(readme) + "\n")
            w.text("engagement.json", json.dumps(engagement_info(session, engagement), indent=2) + "\n")
            w.text("findings/issues.csv", issues_csv(session, engagement))
            w.text("findings/findings.csv", findings_csv(session, engagement))
            w.text("findings/findings.json", json.dumps(findings_json(session, engagement), indent=2) + "\n")
            w.text("findings/findings.md", findings_markdown(session, engagement))
            w.text("jobs.csv", _csv([["job_id", "tool", "target", "status", "exit_code", "created", "started",
                                      "finished", "parse_status", "summary", "command", "evidence",
                                      "authentication", "session_expired"]] + [
                [j.id, tool_name(j.module), j.target, j.status, j.exit_code, j.created_at.isoformat(timespec="seconds"),
                 j.started_at.isoformat(timespec="seconds") if j.started_at else "",
                 j.finished_at.isoformat(timespec="seconds") if j.finished_at else "", j.parse_status, j.summary,
                 command_text(json.loads(j.command or "[]")),
                 evidence_path(j) if include_evidence else "",
                 j.auth_name + (" (Burp keeps the session)" if j.auth_mode == "burp" else ""),
                 j.session_failed_at.isoformat(timespec="seconds") if j.session_failed_at else ""] for j in jobs]))
            w.text("activity.csv", _csv([["time", "action", "detail"]] + [
                [a.ts.isoformat(timespec="seconds"), a.action, a.detail] for a in activity]))
            if include_evidence:
                for job in jobs:
                    folder = Path(job.folder) if job.folder else None
                    # Only folders RunBook created, and only regular files in them: never follow a symlink out.
                    if not folder or not JOB_FOLDER.fullmatch(folder.name) or not folder.is_dir():
                        continue
                    base = evidence_path(job)
                    for root, dirs, files in os.walk(folder, followlinks=False):
                        dirs.sort()
                        for name in sorted(files):
                            file = Path(root) / name
                            rel = file.relative_to(folder).as_posix()
                            if file.is_symlink() or not file.is_file():
                                skipped.append(f"{base}/{rel}")
                                continue
                            w.file(f"{base}/{rel}", file)
            if skipped:
                w.text("evidence/SKIPPED.txt", "Not exported because they aren't regular files (e.g. links):\n"
                       + "".join(f"{s}\n" for s in skipped))
            manifest = "".join(f"{digest}  {name}\n" for digest, name in w.hashes)
            zf.writestr("SHA256SUMS", manifest)
    except BaseException as exc:
        path.unlink(missing_ok=True)
        if isinstance(exc, OSError) and exc.errno in (errno.ENOSPC, errno.EDQUOT):
            raise NotEnoughSpace(f"The disk that holds {path.parent} filled up during the export") from exc
        raise
    return ExportResult(path, filename, len(w.hashes), hashlib.sha256(manifest.encode()).hexdigest())
