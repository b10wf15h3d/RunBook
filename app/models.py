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
    created_at: NaiveDatetime = Field(default_factory=datetime.now)


class ScopeEntry(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    value: str               # normalised URL, hostname, IP address or network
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
    parse_status: str = ""   # ok, empty, failed
    summary: str = ""
    error: str = ""


class Finding(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    job_id: int = Field(index=True)
    module: str
    target: str
    title: str
    severity: str = "info"   # critical, high, medium, low, info, unrated
    detail: str = ""
    raw_file: str = ""       # file in the job folder this finding came from
    triage: str = "new"      # new, confirmed, false_positive, needs_manual
    notes: str = ""
    created_at: NaiveDatetime = Field(default_factory=datetime.now)


class Activity(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    ts: NaiveDatetime = Field(default_factory=datetime.now, index=True)
    engagement_id: int | None = Field(default=None, index=True)
    action: str
    detail: str = ""
