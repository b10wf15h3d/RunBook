"""Database tables. Raw tool output lives on disk; the database holds the portal's own records."""
from __future__ import annotations

from datetime import date, datetime

from pydantic import NaiveDatetime
from sqlmodel import Field, SQLModel

# Times are stored as local time on the Kali box, without a timezone.


class Engagement(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    name: str
    client: str = ""
    start_date: date
    end_date: date
    notes: str = ""
    proxy: str = ""          # upstream proxy for supporting tools, e.g. http://127.0.0.1:8080
    results_dir: str = ""    # optional override of the results folder for this engagement
    # "web" (Web application) or "infra" (External infrastructure). Decides which module groups are
    # offered. Existing databases get "web" for old engagements (see add_missing_columns in app/db.py).
    kind: str = "web"
    last_issue: int = 0      # the highest issue number (RB-001) given out so far. Numbers are never reused.
    created_at: NaiveDatetime = Field(default_factory=datetime.now)


class ScopeEntry(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    value: str               # normalised URL, hostname, IP address or network
    # No longer used. Kept because databases from before scope became one list have this column and
    # require a value in it.
    production: bool = False


class Service(SQLModel, table=True):
    """A service discovered by Nmap (or a web service found by httpx)."""
    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    job_id: int
    host: str
    port: int
    protocol: str = "tcp"
    name: str = ""
    product: str = ""
    version: str = ""
    tls: bool = False
    url: str = ""            # set for web services
    addresses: str = ""      # where Nmap found it, for a name with several addresses: "203.0.113.5, 203.0.113.6"
    method: str = ""         # Nmap's naming method: "probed" (service detection) or "table" (port number guess)
    in_scope: bool = False
    discovered_at: NaiveDatetime = Field(default_factory=datetime.now)
    # Set by httpx: did the service answer HTTP, and what did it say? None = not probed yet.
    probe_live: bool | None = None
    probe_status: int | None = None
    probe_title: str = ""
    probe_server: str = ""
    probe_tech: str = ""
    probe_screenshot: str = ""   # link to the latest screenshot of the page (/jobs/<id>/files/<path>)
    probed_at: NaiveDatetime | None = None
    # The Nmap job that scanned this port on this host and didn't find it open any more. None = still there, as
    # far as RunBook knows. These services are kept for the record, but not offered to tools or drawn on the map.
    gone_job: int | None = None


class Job(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    module: str
    target: str
    options: str = "{}"      # JSON
    command: str = "[]"      # JSON list of arguments, exactly as run
    status: str = "queued"   # queued, running, finished, failed, stopped
    exit_code: int | None = None
    created_at: NaiveDatetime = Field(default_factory=datetime.now)
    started_at: NaiveDatetime | None = None
    finished_at: NaiveDatetime | None = None
    folder: str = ""
    pid: int | None = None   # the running tool's process-group leader, while it runs (for orphan cleanup)
    pid_started: str = ""    # when that process started, so a PID used again by another program isn't mistaken for it
    parse_status: str = ""   # ok, empty, failed
    summary: str = ""
    error: str = ""
    # Authentication: the profile the job ran with (None = unauthenticated), as it was when queued.
    auth_profile_id: int | None = None
    auth_name: str = ""
    auth_mode: str = ""      # headers or burp
    # Session checks while the job ran: the last check that found the session logged in, and the first
    # that found it expired. A job whose session expired has both.
    session_ok_at: NaiveDatetime | None = None
    session_failed_at: NaiveDatetime | None = None


class AuthProfile(SQLModel, table=True):
    """How web tools authenticate to one in-scope URL: headers RunBook sends, or a session Burp keeps.
    Header values are never shown again after saving, and are replaced by «Name: Header» placeholders
    in commands, command.txt, live output, stdout.log and exports."""
    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    name: str
    applies_to: str               # an in-scope URL: offered to web targets on it and beneath it
    mode: str = "headers"         # "headers" (RunBook sends them) or "burp" (Burp's session rules add them)
    headers: str = ""             # "Name: value" lines; secret
    check_url: str = ""           # logged-in check: GET this, beneath applies_to ("" = no check)
    check_kind: str = "contains"  # contains (200 and text), status (200), not_redirect (no redirect to text)
    check_text: str = ""
    interval: int = 5             # minutes between checks while a job runs; 0 = only before and after
    on_expiry: str = "mark"       # mark (keep running, mark the job) or stop (stop the job)
    exclude_paths: str = ""       # paths never requested, one per line
    clear_on_end: bool = True     # clear the header values when the engagement ends
    cleared: bool = False
    status: str = "unchecked"     # unchecked, ok, expired, error, cleared
    status_detail: str = ""
    checked_at: NaiveDatetime | None = None
    created_at: NaiveDatetime = Field(default_factory=datetime.now)


class Finding(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    job_id: int = Field(index=True)
    module: str
    target: str
    title: str
    severity: str = "info"   # the tool's rating: critical, high, medium, low, info, unrated. Never changed.
    rating: str = ""         # your rating, one of the same values; empty: the tool's applies
    detail: str = ""
    raw_file: str = ""       # file in the job folder this finding came from
    triage: str = "new"      # new, confirmed, false_positive, needs_manual
    notes: str = ""
    created_at: NaiveDatetime = Field(default_factory=datetime.now)
    found_at: NaiveDatetime | None = None   # when the tool reported it, for tools that say
    after_session_expired: bool = False     # reported after the job's session was found expired
    issue_number: int | None = Field(default=None, index=True)   # its issue's number (RB-001): app/issues.py
    retest: str = ""         # after the client's fix: "" (not retested), fixed or present

    @property
    def rated_severity(self) -> str:
        """The severity to show, sort and count by: your rating if you've set one, else the tool's."""
        return self.rating or self.severity


class Activity(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    ts: NaiveDatetime = Field(default_factory=datetime.now, index=True)
    engagement_id: int | None = Field(default=None, index=True)
    action: str
    detail: str = ""


class AppSetting(SQLModel, table=True):
    """Portal-wide settings changed from the UI (e.g. the concurrency limit). These override the boot
    defaults from config.toml, so a choice made in the app survives a restart."""
    key: str = Field(primary_key=True)
    value: str = ""
