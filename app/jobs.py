"""The job runner: a few jobs at once, live output, evidence folders, parsing.

Jobs run in a background thread inside the portal process, so they carry on if the
browser is closed. Each tool runs under a pseudo-terminal so it doesn't buffer its
output, and in its own process group so Stop can end it and anything it started.
"""
from __future__ import annotations

import codecs
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
import pty
import re
import select as io_select
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import termios
import threading
import time
import traceback
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from sqlmodel import col, select, update

from app import auth, issues
from app.config import settings
from app.core import SWEEP_TARGET, engagement_folder, queued_job_check, running_job_check, scope_entries
from app.db import log_activity, one_transaction, session_scope
from app.models import AuthProfile, Engagement, Finding, Job, Service
from app.registry import get_module
from app.scope import ScopeError, in_scope, matches, normalise, parse_target

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*(\x07|\x1b\\)|\x1b[@-Z\\-_]")
MAX_MEMORY_LINES = 20000
KEEP_OUTPUT_FOR_JOBS = 30   # finished jobs whose output stays in memory; older ones reload from stdout.log
ACTIVE = ("queued", "running")
SECONDS_PER_MINUTE = 60     # for session check intervals; the tests make it shorter
SESSION_LOG = "session-checks.jsonl"
MAX_LINE = 65536            # characters; a longer line of output is broken up
MAX_LIVE_LINE = 4096        # characters of a line kept for the live output. stdout.log has all of it
MIN_FREE_BYTES = 200 * 1024 * 1024    # a job isn't started with less free space than this for its evidence
# host_key for a job that must run on its own (a Nuclei-network sweep touches every service, so it can't
# share the box with anything). It never collides with a real hostname.
EXCLUSIVE_HOST = "\x00exclusive"
TERM_GRACE = 5.0            # seconds a tool has to end after SIGTERM before everything it started is killed
DRAIN_SECONDS = 3.0         # how long to go on reading a tool's output after it has exited
SCOPE_CHECK_SECONDS = 60    # how often running jobs are checked against the scope and dates again
LOOKUP_SECONDS = 300        # how long the addresses of a host name are remembered
SAVE_ATTEMPTS = 3           # tries at saving a job's results while the database is busy
DISK_FULL = "The disk filled up during the scan. Free some space, then run it again."


def lookup(name: str) -> tuple[str, ...]:
    """The addresses a host name stands for, or () if it can't be looked up."""
    try:
        found = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError, ValueError):
        return ()
    return tuple(sorted({item[4][0].split("%")[0] for item in found}))


def disk_full(exc: BaseException) -> bool:
    return (isinstance(exc, OSError) and exc.errno in (errno.ENOSPC, errno.EDQUOT)) or "disk is full" in str(exc)


def _group_alive(proc: subprocess.Popen) -> bool:
    proc.poll()      # collect the leader if it has ended, so it doesn't count as still there
    try:
        os.killpg(proc.pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _finish_off(proc: subprocess.Popen) -> None:
    """Wait for a tool's whole process group to end, then SIGKILL whatever is left of it."""
    deadline = time.monotonic() + TERM_GRACE
    while time.monotonic() < deadline:
        if not _group_alive(proc):
            return
        time.sleep(0.1)
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def process_started(pid: int) -> str:
    """When a process started, as "<this boot>:<clock ticks since boot>", or "" if it's gone. With its PID, that
    names one process and no other, whatever the program is called."""
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        stat = Path(f"/proc/{pid}/stat").read_text(errors="replace")
    except OSError:
        return ""
    # The program's name is in brackets and can hold anything, so count the fields after the last one.
    fields = stat.rpartition(")")[2].split()
    return f"{boot}:{fields[19]}" if len(fields) > 19 and fields[0] not in ("Z", "X") else ""


def _process_matches(pid: int | None, command: list[str], started: str = "") -> bool:
    """Is `pid` still the tool this job launched? Jobs run in their own process group (start_new_session=True),
    so the job's recorded pid is the group leader. Before killing that group on restart we confirm it's the same
    process, by when it started, so a PID reused by an unrelated process after a crash or reboot is never killed.
    A job recorded by an older RunBook has no start time, and is matched on the program's name instead."""
    if not pid or not command:
        return False
    if started:
        return process_started(pid) == started
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            argv = [a.decode("utf-8", "replace") for a in fh.read().split(b"\0") if a]
    except OSError:
        return False
    want = os.path.basename(command[0])
    return bool(want) and any(os.path.basename(a) == want for a in argv)


def _kill_group(pid: int) -> None:
    """Terminate a process group by its leader pid: SIGTERM, then SIGKILL a moment later."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pid, sig)
        except OSError:
            return
        time.sleep(0.3)


class LineSplitter:
    """Turns a tool's output, as it arrives, into lines with session values replaced.

    Only new data is searched for line endings, so one enormous line doesn't get slower as it grows. A line
    over MAX_LINE is broken up. The last few characters are held back when that happens, so a session value
    that has only partly arrived isn't written out in two halves."""

    def __init__(self, secret_pairs: list[tuple[str, str]]) -> None:
        self.pairs = secret_pairs
        self.keep = max((len(secret) for secret, _ in secret_pairs), default=1) - 1
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.pending: list[str] = []
        self.size = 0

    def feed(self, data: bytes) -> list[str]:
        *ended, rest = re.split(r"\r\n|\n|\r", self.decoder.decode(data))
        lines = []
        for part in ended:
            self._add(part)
            lines += self._take(everything=True)
        self._add(rest)
        return lines + (self._take(everything=False) if self.size > MAX_LINE + self.keep else [])

    def finish(self) -> list[str]:
        self._add(self.decoder.decode(b"", final=True))
        return self._take(everything=True)

    def _add(self, text: str) -> None:
        self.pending.append(text)
        self.size += len(text)

    def _take(self, everything: bool) -> list[str]:
        text = auth.redact("".join(self.pending), self.pairs)
        end = len(text) if everything else len(text) - self.keep
        pieces = [text[i:min(i + MAX_LINE, end)] for i in range(0, end, MAX_LINE)]
        self.pending = [text[end:]] if end < len(text) else []
        self.size = len(text) - end
        return pieces


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


class JobRunner:
    """Runs queued jobs. A single dispatcher thread decides what may start and launches a worker thread
    per job, so all the scheduling rules live in one place: at most settings.max_concurrent_jobs jobs at
    once, never two that reach the same address, and a sweep (Nuclei network) only ever on its own. The database's
    atomic claim (UPDATE ... WHERE status='queued') is the final guard against a job starting twice."""

    # Only one dispatcher runs per process. The app uses the module-global `runner`; a test may build a
    # throwaway JobRunner() to exercise restart recovery, and it must not start a second dispatcher that
    # competes for the shared database.
    _dispatcher_guard = threading.Lock()
    _dispatcher_thread: "threading.Thread | None" = None

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._output: dict[int, list[str]] = {}
        self._dropped: dict[int, int] = {}   # lines trimmed from the front of each job's buffer
        # Jobs running now: id -> its process (None between reserving the slot and the tool starting).
        self._running: dict[int, subprocess.Popen | None] = {}
        self._running_host: dict[int, str] = {}   # id -> host_key, for the one-job-per-host rule
        self._running_nets: dict[int, list] = {}  # id -> the networks that host stood for when it started
        self._addresses: dict[str, tuple[float, tuple[str, ...]]] = {}   # host name -> (when, addresses)
        self._scope_checked = time.monotonic()
        self._stop_requested: set[int] = set()
        self._stop_reason: dict[int, str] = {}    # why RunBook itself stopped a job
        self._expired_stop: set[int] = set()     # jobs stopped because their session expired
        self._held: set[int] = set()             # jobs left in the queue by the last run of RunBook (see start)
        self._thread: threading.Thread | None = None
        self._wake = threading.Event()     # nudges the dispatcher: a job was enqueued, ended, or resumed
        self._resume = threading.Event()   # cleared while a backup is being restored
        self._resume.set()

    # --- control --------------------------------------------------------------
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        with session_scope() as session:
            for job in session.exec(select(Job).where(Job.status == "running")):
                command = json.loads(job.command) if job.command else []
                pid = job.pid
                if _process_matches(pid, command, job.pid_started):
                    # The tool outlived the previous RunBook process and is still hitting the client
                    # with no way to stop it from the UI. Stop its process group now.
                    _kill_group(pid)
                    job.error = (f"Interrupted: RunBook restarted while this scan was running. The tool "
                                 f"(PID {pid}) was still active after the restart and has been stopped.")
                    log_activity(session, job.engagement_id, "orphan scan stopped",
                                 f"Job #{job.id} ({job.module} on {job.target}): PID {pid} was still running "
                                 "after a restart and was stopped.")
                else:
                    job.error = "Interrupted: RunBook was restarted while this job was running"
                job.status = "failed"
                job.pid = None
                job.finished_at = datetime.now()
                session.add(job)
            session.commit()
            # Jobs still queued from before wait for you to say so. They may be days old, and the time agreed
            # with the client may have passed. Jobs queued from now on run as usual.
            self._held = set(session.exec(select(Job.id).where(Job.status == "queued")))
        with JobRunner._dispatcher_guard:
            running = JobRunner._dispatcher_thread
            if running is not None and running.is_alive():
                return      # a dispatcher is already running in this process
            self._thread = threading.Thread(target=self._dispatch_loop, name="runbook-dispatch", daemon=True)
            JobRunner._dispatcher_thread = self._thread
            self._thread.start()

    def enqueue(self, job_id: int) -> None:
        # The job is already saved as "queued"; just wake the dispatcher to consider it.
        self._wake.set()

    def held_jobs(self) -> list[int]:
        """Jobs left in the queue when RunBook last stopped, which don't start until release_held()."""
        if not self._held:
            return []
        with session_scope() as session:
            waiting = set(session.exec(select(Job.id).where(col(Job.id).in_(self._held), Job.status == "queued")))
        self._held &= waiting
        return sorted(waiting)

    def release_held(self) -> int:
        """Let the held jobs run, in their order in the queue."""
        count = len(self.held_jobs())
        self._held = set()
        self._wake.set()
        return count

    def clear_held(self) -> int:
        """Take the held jobs off the queue."""
        return sum(self.remove(job_id) for job_id in self.held_jobs())

    def kick(self) -> None:
        """Nudge the dispatcher to re-evaluate now (e.g. after the concurrency limit was raised)."""
        self._wake.set()

    def _max_concurrent(self) -> int:
        return max(1, settings.max_concurrent_jobs)

    def running_jobs(self) -> list[int]:
        with self._lock:
            return sorted(self._running)

    @property
    def current_job(self) -> int | None:
        with self._lock:
            return next(iter(sorted(self._running)), None)

    @property
    def paused(self) -> bool:
        return not self._resume.is_set()

    def pause(self) -> None:
        """Hold the queue: no new job starts until resume(). Used while a backup is restored."""
        self._resume.clear()

    def resume(self) -> None:
        self._resume.set()
        self._wake.set()

    def shutdown(self) -> None:
        """Stop every running tool when RunBook itself is shutting down, so a scan doesn't outlive the
        portal and keep hitting the client. Called from the app's lifespan on exit."""
        with self._lock:
            procs = [p for p in self._running.values() if p]
        for thread in [self._terminate(proc) for proc in procs]:
            if thread:       # wait, or the process could exit before the SIGKILL is sent
                thread.join(TERM_GRACE + 1)

    def forget_all(self) -> None:
        """Drop all kept live output, after the database was replaced by a restore."""
        with self._lock:
            self._output.clear()
            self._dropped.clear()
        self._held = set()      # a restore takes queued jobs off the queue

    def remove(self, job_id: int) -> bool:
        """Take a job off the queue. Never touches a job that has started, even a moment ago."""
        with session_scope() as session:
            job = session.get(Job, job_id)
            if not job:
                return False
            # Only succeeds if the worker hasn't claimed the job in the meantime.
            claimed = session.exec(update(Job).where(Job.id == job_id, Job.status == "queued").values(
                status="stopped", finished_at=datetime.now(),
                summary="Removed from the queue before it started")).rowcount
            session.commit()
            if claimed:
                log_activity(session, job.engagement_id, "job stopped", f"Job #{job_id} removed from queue")
            return bool(claimed)

    def stop(self, job_id: int) -> bool:
        if self.remove(job_id):
            return True
        with self._lock:
            if job_id in self._running:
                # Also covers the moments before the tool starts (e.g. while recording its version):
                # _run checks this flag before starting the tool.
                self._stop_requested.add(job_id)
                proc = self._running.get(job_id)
                if proc:
                    self._terminate(proc)
                return True
        return False

    def stop_all(self) -> int:
        count = 0
        with session_scope() as session:
            cleared = []
            for job in session.exec(select(Job).where(Job.status == "queued")):
                job.status = "stopped"
                job.finished_at = datetime.now()
                job.summary = "Removed from the queue by Stop everything"
                session.add(job)
                cleared.append((job.engagement_id, job.id))
                count += 1
            session.commit()
            for engagement_id, job_id in cleared:
                log_activity(session, engagement_id, "job stopped", f"Job #{job_id} removed from queue by Stop everything")
            log_activity(session, None, "stop everything", f"{count} queued job(s) cleared")
        for job_id in self.running_jobs():
            if self.stop(job_id):
                count += 1
        return count

    @staticmethod
    def _terminate(proc: subprocess.Popen) -> "threading.Thread | None":
        """SIGTERM the tool's process group now, and SIGKILL what is left of it after TERM_GRACE seconds.
        The whole group is waited for, not only its leader: something the tool started can ignore SIGTERM."""
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return None
        except PermissionError:
            pass
        thread = threading.Thread(target=_finish_off, args=(proc,), daemon=True)
        thread.start()
        return thread

    def enforce_scope(self, engagement_id: int | None = None) -> list[int]:
        """Stop running jobs that the scope or the engagement's dates no longer allow, and say why on each.
        Called when an engagement is saved and every SCOPE_CHECK_SECONDS, so a job can't carry on past the
        agreed end date. Queued jobs are checked when they are due to start. Returns the jobs stopped."""
        running = self.running_jobs()
        if not running:
            return []
        refused = []
        with session_scope() as session:
            query = select(Job).where(col(Job.id).in_(running))
            if engagement_id is not None:
                query = query.where(Job.engagement_id == engagement_id)
            for job in session.exec(query.order_by(Job.id)).all():
                engagement = session.get(Engagement, job.engagement_id)
                reason = running_job_check(scope_entries(session, engagement.id), engagement, get_module(job.module),
                                           job.target, json.loads(job.command) if job.command else [])
                if reason:
                    refused.append((job.id, job.engagement_id, job.target, reason))
            stopped = []
            for job_id, owner, target, reason in refused:
                with self._lock:
                    if job_id not in self._running or job_id in self._stop_requested:
                        continue
                    self._stop_reason[job_id] = reason
                    self._stop_requested.add(job_id)
                    proc = self._running[job_id]
                    if proc:
                        self._terminate(proc)
                stopped.append(job_id)
                log_activity(session, owner, "job stopped", f"Job #{job_id} on {target} stopped by RunBook: {reason}")
        return stopped

    def enforce_time_limit(self) -> list[int]:
        """Stop jobs that have run for longer than the limit in Settings, if there is one."""
        hours = settings.max_job_hours
        running = self.running_jobs() if hours else []
        if not running:
            return []
        stopped = []
        with session_scope() as session:
            late = datetime.now() - timedelta(hours=hours)
            for job in session.exec(select(Job).where(col(Job.id).in_(running), Job.started_at < late)).all():
                reason = f"It ran for longer than the {hours}-hour limit in Settings"
                with self._lock:
                    if job.id not in self._running or job.id in self._stop_requested:
                        continue
                    self._stop_reason[job.id] = reason
                    self._stop_requested.add(job.id)
                    proc = self._running[job.id]
                    if proc:
                        self._terminate(proc)
                stopped.append(job.id)
                log_activity(session, job.engagement_id, "job stopped",
                             f"Job #{job.id} on {job.target} stopped by RunBook: {reason}")
        return stopped

    # --- output ---------------------------------------------------------------
    def lines(self, job_id: int, start: int = 0) -> list[str]:
        """Output lines from absolute index `start`. Falls back to stdout.log for jobs from earlier
        sessions. `start` counts every line ever emitted; the buffer keeps only the most recent
        MAX_MEMORY_LINES, so a dropped-line offset maps `start` onto what's still in memory. Without
        it, once lines were trimmed the stream's index ran off the end and the live view froze."""
        with self._lock:
            if job_id in self._output:
                offset = self._dropped.get(job_id, 0)
                return self._output[job_id][max(0, start - offset):]
        with session_scope() as session:
            job = session.get(Job, job_id)
            folder = Path(job.folder) if job and job.folder else None
        if folder and (folder / "stdout.log").exists():
            text = (folder / "stdout.log").read_text(encoding="utf-8", errors="replace")
            loaded = [re.sub(r"^\[[^\]]*\] ", "", line) for line in text.splitlines()]
            with self._lock:
                self._output.setdefault(job_id, loaded)
                return self._output[job_id][start:]
        return []

    def forget(self, job_ids) -> None:
        """Drop cached output for jobs that no longer exist."""
        with self._lock:
            for job_id in job_ids:
                self._output.pop(job_id, None)
                self._dropped.pop(job_id, None)

    def _trim_output(self) -> None:
        """Keep live output in memory only for the most recent jobs, never dropping a running one."""
        with self._lock:
            if len(self._output) > KEEP_OUTPUT_FOR_JOBS:
                for old in sorted(self._output)[: len(self._output) - KEEP_OUTPUT_FOR_JOBS]:
                    if old not in self._running:
                        self._output.pop(old, None)

    def _emit(self, job_id: int, line: str) -> None:
        with self._lock:
            buf = self._output.setdefault(job_id, [])
            buf.append(line)
            if len(buf) > MAX_MEMORY_LINES:
                trimmed = len(buf) - MAX_MEMORY_LINES
                del buf[:trimmed]
                self._dropped[job_id] = self._dropped.get(job_id, 0) + trimmed

    # --- dispatcher and workers ------------------------------------------------
    def _dispatch_loop(self) -> None:
        """Start as many eligible jobs as the rules allow, then wait to be woken (a job was enqueued or
        ended, or the runner was resumed). The timeout is a safety net so nothing can stall."""
        while True:
            self._resume.wait()
            try:
                if time.monotonic() - self._scope_checked >= SCOPE_CHECK_SECONDS:
                    self._scope_checked = time.monotonic()
                    self.enforce_scope()
                self.enforce_time_limit()
                self._try_start_jobs()
            except Exception:
                traceback.print_exc()
            self._wake.wait(timeout=5.0)
            self._wake.clear()

    def _host_key(self, job: Job) -> str:
        """The key a job occupies while it runs. A sweep takes the box exclusively; everything else is
        keyed by its target host, so two jobs never hit the same host at once."""
        module = get_module(job.module)
        if (module and getattr(module, "sweep", False)) or job.target == SWEEP_TARGET:
            return EXCLUSIVE_HOST
        try:
            # parse_target understands host:port services, URLs, IPs and networks (unlike normalise,
            # which rejects a host:port), so the key is the bare host for all of them.
            return str(parse_target(job.target).host).lower()
        except ScopeError:
            return job.target.lower()

    def _addresses_of(self, name: str) -> tuple[str, ...]:
        now = time.monotonic()
        cached = self._addresses.get(name)
        if cached is None or now - cached[0] > LOOKUP_SECONDS:
            cached = self._addresses[name] = (now, lookup(name))
        return cached[1]

    def _networks(self, host_key: str) -> list:
        """The addresses a host key covers: the address or network itself, or what the name resolves to."""
        if host_key == EXCLUSIVE_HOST:
            return []
        try:
            return [ipaddress.ip_network(host_key, strict=False)]
        except ValueError:
            return [ipaddress.ip_network(address) for address in self._addresses_of(host_key)]

    @staticmethod
    def _overlap(host_key: str, nets: list, other_key: str, other_nets: list) -> bool:
        """Could two jobs reach the same machine? The same name, or any address in common."""
        return host_key == other_key or any(a.version == b.version and a.overlaps(b)
                                            for a in nets for b in other_nets)

    def _try_start_jobs(self) -> int:
        """Launch every queued job that can run right now, newest scheduling decision each time."""
        started = 0
        while True:
            with self._lock:
                if not self._resume.is_set() or len(self._running) >= self._max_concurrent():
                    break
                busy = [(key, self._running_nets.get(job_id, [])) for job_id, key in self._running_host.items()]
                any_running = bool(self._running)
            any_exclusive = any(key == EXCLUSIVE_HOST for key, _ in busy)
            claimed = self._claim_next(busy, any_running, any_exclusive)
            if not claimed:
                break
            job_id, host_key, nets = claimed
            with self._lock:
                self._running[job_id] = None          # a slot is taken; the process is set once it starts
                self._running_host[job_id] = host_key
                self._running_nets[job_id] = nets
            try:
                threading.Thread(target=self._run_wrapper, args=(job_id,),
                                 name=f"runbook-job-{job_id}", daemon=True).start()
            except Exception:
                # Couldn't start a worker (e.g. the OS is out of threads). Undo the reservation and put
                # the job back to queued so it isn't left claimed-but-never-run, then wait for a slot.
                traceback.print_exc()
                with self._lock:
                    self._running.pop(job_id, None)
                    self._running_host.pop(job_id, None)
                    self._running_nets.pop(job_id, None)
                self._requeue(job_id)
                break
            started += 1
        return started

    def _requeue(self, job_id: int) -> None:
        """Put a claimed job back on the queue (used when its worker couldn't be started)."""
        try:
            with session_scope() as session:
                session.exec(update(Job).where(Job.id == job_id, Job.status == "running")
                             .values(status="queued", started_at=None))
                session.commit()
        except Exception:
            traceback.print_exc()

    def _claim_next(self, busy: list[tuple[str, list]], any_running: bool, any_exclusive: bool):
        """Find the lowest-id queued job that may run alongside what's already running, and claim it in
        the database. Returns (job_id, host_key, networks) or None. Only the dispatcher calls this, so there's
        no race between picking a job and reserving its host."""
        with session_scope() as session:
            # Read them all first: looking a name up can take a while, and mustn't hold the database.
            queued = session.exec(select(Job).where(Job.status == "queued").order_by(Job.id)).all()
            candidates = [(job.id, self._host_key(job)) for job in queued if job.id not in self._held]
            waiting: list[tuple[str, list]] = []   # earlier jobs still waiting: later ones don't jump ahead
            for job_id, host_key in candidates:
                if host_key == EXCLUSIVE_HOST and any_running:
                    return None       # a sweep waits until the box is clear, and later jobs wait behind it
                if host_key != EXCLUSIVE_HOST and any_exclusive:
                    continue          # nothing else runs while a sweep does
                nets = self._networks(host_key)
                if any(self._overlap(host_key, nets, *other) for other in busy + waiting):
                    waiting.append((host_key, nets))
                    continue          # that machine already has a job
                claimed = session.exec(update(Job).where(Job.id == job_id, Job.status == "queued")
                                       .values(status="running", started_at=datetime.now())).rowcount
                session.commit()
                if claimed:
                    return job_id, host_key, nets
                # Someone stopped/removed it in the meantime; keep looking.
        return None

    def _run_wrapper(self, job_id: int) -> None:
        try:
            self._run(job_id)
        except Exception as exc:
            traceback.print_exc()
            self._mark_failed(job_id, DISK_FULL if disk_full(exc) else traceback.format_exc(limit=5))
        finally:
            with self._lock:
                self._running.pop(job_id, None)
                self._running_host.pop(job_id, None)
                self._running_nets.pop(job_id, None)
                self._stop_requested.discard(job_id)
                self._stop_reason.pop(job_id, None)
            # A worker has exited, so its job cannot still be running. If _run was interrupted before it
            # recorded a result (e.g. the database was briefly locked and both the normal and the error
            # path failed to write), the row would otherwise stay 'running' forever — a phantom that the
            # Jobs tab shows as live and that the one-per-host rule would keep honouring. Close it here.
            self._finalize_stuck(job_id)
            self._trim_output()
            self._wake.set()      # a slot freed up: let the dispatcher start the next job

    @staticmethod
    def _mark_failed(job_id: int, error: str) -> None:
        try:
            with session_scope() as session:
                job = session.get(Job, job_id)
                if job and job.status == "running":
                    job.status = "failed"
                    job.error = error
                    job.finished_at = datetime.now()
                    job.pid = None
                    session.add(job)
                    session.commit()
        except Exception:
            traceback.print_exc()

    def _finalize_stuck(self, job_id: int, attempts: int = 3) -> None:
        for _ in range(attempts):
            try:
                with session_scope() as session:
                    job = session.get(Job, job_id)
                    if not job or job.status != "running":
                        return
                    job.status = "failed"
                    job.finished_at = datetime.now()
                    job.pid = None
                    if not job.error:
                        job.error = ("The job ended without recording a result (the runner was interrupted "
                                     "or the database was busy). Run it again.")
                    session.add(job)
                    session.commit()
                    return
            except Exception:
                time.sleep(0.3)   # database busy: give it a moment and try again

    def _run(self, job_id: int) -> None:
        with session_scope() as session:
            job = session.get(Job, job_id)
            # The dispatcher already claimed the job (status 'running', started_at set).
            if not job or job.status != "running":
                return
            engagement = session.get(Engagement, job.engagement_id)
            module = get_module(job.module)
            if module is None:
                raise RuntimeError(f"Module '{job.module}' is no longer available")
            command: list[str] = json.loads(job.command)
            options: dict[str, str] = json.loads(job.options)
            started = job.started_at or datetime.now()
            with self._lock:
                self._output[job_id] = []
                self._dropped[job_id] = 0

            # Scope and dates are checked again now, not just when Run was pressed: the scope may
            # have been edited, or the engagement may have ended, while the job waited in the queue.
            reason = queued_job_check(session, engagement, module, job.target, command)
            if reason:
                job.status = "failed"
                job.finished_at = datetime.now()
                job.error = f"Refused when the job was due to start: {reason}"
                session.add(job)
                session.commit()
                log_activity(session, job.engagement_id, "job refused", f"Job #{job.id} {module.name} on "
                             f"{job.target}: {reason}")
                return

            profile = None
            if job.auth_profile_id is not None:
                auth.clear_ended(session, engagement)
                profile = session.get(AuthProfile, job.auth_profile_id)
                reason = auth_start_reason(profile, engagement, job)
                check_reason = "" if reason else auth.check_refused(session, engagement, profile)
                if check_reason:
                    reason = f"{profile.name}'s session check {profile.check_url}: {check_reason}"
                if reason:
                    job.status = "failed"
                    job.finished_at = datetime.now()
                    job.error = f"Refused when the job was due to start: {reason}"
                    session.add(job)
                    session.commit()
                    log_activity(session, job.engagement_id, "job refused", f"Job #{job.id} {module.name} on "
                                 f"{job.target}: {reason}")
                    return
                session.expunge(profile)
            proxy = engagement.proxy

            free = free_space(engagement_folder(engagement))
            if free is not None and free < MIN_FREE_BYTES:
                job.status = "failed"
                job.finished_at = datetime.now()
                job.error = (f"Not started: only {free // (1024 * 1024)} MB is free on the disk that holds the "
                             "evidence. Free some space, then run it again.")
                session.add(job)
                session.commit()
                log_activity(session, job.engagement_id, "job refused", f"Job #{job.id} {module.name} on "
                             f"{job.target}: not enough free disk space")
                return

            folder = engagement_folder(engagement) / module.id / f"{started:%Y-%m-%d_%H%M%S}_job{job.id}"
            folder.mkdir(parents=True, exist_ok=False)
            job.folder = str(folder)
            session.add(job)
            session.commit()
            log_activity(session, job.engagement_id, "job started", f"Job #{job.id} {module.name} on {job.target}")
            target = job.target

        # command.txt holds placeholders such as «Admin user: Cookie»; the real values are only in the
        # command the tool is started with, and are replaced again in everything RunBook writes.
        (folder / "command.txt").write_text(shlex.join(command) + "\n", encoding="utf-8")
        self._write_versions(folder, module, options, profile)
        pairs = auth.secrets(profile) if profile else []
        monitor = SessionMonitor(self, job_id, profile, proxy, folder) if profile and profile.check_url else None
        refused = ""
        if monitor and job_id not in self._stop_requested:
            if monitor.check("before") is not True:
                refused = monitor.last_text
        if job_id in self._stop_requested or refused:
            exit_code = None   # stopped (or refused) before the tool started
            text = (f"Not started: {profile.name}'s session isn't logged in ({refused})" if refused
                    else "Stopped before the tool started.")
            self._emit(job_id, text)
            with (folder / "stdout.log").open("a", encoding="utf-8") as fh:
                fh.write(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {text}\n")
        else:
            real = [fill_placeholders(part, auth.real_values(profile)) for part in command] if profile else command
            if monitor:
                monitor.start()
            began = time.monotonic()
            try:
                exit_code = self._execute(job_id, real, folder, module.stdout_file, pairs, module.environment(folder))
            finally:
                if monitor:
                    monitor.stop()
            with (folder / "versions.txt").open("a", encoding="utf-8") as fh:
                fh.write(f"ran for: {time.monotonic() - began:.0f} seconds\n")
            if monitor:
                monitor.check("after")
            try:
                module.tidy(folder)
            except OSError as exc:
                self._emit(job_id, f"[RunBook] Couldn't tidy the job's folder: {exc}")

        stopped = job_id in self._stop_requested
        stop_reason = self._stop_reason.pop(job_id, "")
        expired_stop = job_id in self._expired_stop
        self._stop_requested.discard(job_id)
        self._expired_stop.discard(job_id)
        if refused:
            status = "failed"
        elif stopped:
            status = "stopped"
        elif exit_code in module.ok_exit_codes:
            status = "finished"
        else:
            status = "failed"

        findings, services, probes, coverage, parse_status, summary = [], [], [], None, "", ""
        if refused:
            parse_status, summary = "", f"Not started: the session isn't logged in ({refused})"
        elif exit_code is None:
            parse_status, summary = "", "Stopped before the tool started"
        else:
            try:
                result = module.parse(folder, target)
                findings, services, probes = result.findings, result.services, result.probes
                parse_status, summary, coverage = result.status, result.summary, result.coverage
            except Exception as exc:  # ParseError or anything unexpected: never report a clean result
                parse_status = "failed"
                summary = f"Parse failed: check raw output ({exc})"
        if stopped and parse_status not in ("failed", ""):
            summary = f"Stopped early, results may be partial. {summary}"
        elif not stopped and parse_status in ("ok", "empty"):
            # The tool finished on its own, but may have stopped at its own time limit with only
            # part of the work done. Flag that, so a partial scan isn't mistaken for a clean result.
            try:
                partial = module.partial_reason(folder)
            except Exception:
                partial = ""
            if partial:
                parse_status = "partial"
                summary = f"Partial: {partial}, results may be incomplete. {summary}"
        # A script that crashed tested nothing, so the job isn't a full check. Which ports a port scan covered
        # isn't affected, so what it shows as gone still stands.
        ports_complete = parse_status == "ok"
        crashed = module.crashed_scripts(folder) if parse_status in ("ok", "empty", "partial") else []
        if crashed:
            parse_status = "partial"
            what = (f"script {crashed[0]} crashed, so what it tests" if len(crashed) == 1 else
                    f"scripts {', '.join(crashed)} crashed, so what they test")
            summary = f"Not fully checked: Nmap's {what} is unknown. {summary}"
        # Session values a tool printed or echoed into its findings are replaced too.
        for f in findings:
            f.title, f.detail = auth.redact(f.title, pairs), auth.redact(f.detail, pairs)
        ok_at, failed_at = (monitor.ok_at, monitor.failed_at) if monitor else (None, None)
        if failed_at:
            window = f"between {ok_at:%H:%M} and {failed_at:%H:%M}" if ok_at else f"by {failed_at:%H:%M}"
            later = [f for f in findings if f.found_at and ok_at and f.found_at > ok_at]
            if expired_stop:
                note = f"Stopped: {profile.name}'s session expired {window}."
            else:
                note = f"{profile.name}'s session expired {window}: results after {ok_at:%H:%M} may be unauthenticated" \
                    if ok_at else f"{profile.name}'s session expired {window}: results may be unauthenticated"
                note += (f" ({len(later)} finding{'' if len(later) == 1 else 's'} marked)." if later else ".")
            summary = f"{note} {summary}".strip()
        elif monitor and monitor.no_answer and parse_status in ("ok", "empty", "partial"):
            # The target went quiet during the scan, so a list of nothing found means little.
            if parse_status == "ok":
                parse_status = "partial"
            summary = f"Not fully checked: {monitor.no_answer} {summary}"
        if stop_reason:
            summary = f"Stopped by RunBook. {stop_reason}. {summary}".strip()
        (folder / "findings.json").write_text(json.dumps({
            "job": job_id, "module": module.id, "target": target, "parse_status": parse_status,
            "summary": summary, "findings": [f.as_dict() for f in findings],
        }, indent=2), encoding="utf-8")

        def save(session) -> None:
            job = session.get(Job, job_id)
            job.status = status
            job.exit_code = exit_code
            job.finished_at = datetime.now()
            job.pid, job.pid_started = None, ""   # the tool has exited; no orphan to clean up
            job.parse_status = parse_status
            job.summary = summary
            if refused:
                job.error = f"Refused: {profile.name}'s session isn't logged in ({refused}). Update the profile's values."
            elif status == "failed" and not job.error:
                job.error = f"{module.binary} exited with code {exit_code}"
            job.session_ok_at, job.session_failed_at = ok_at, failed_at
            session.add(job)
            saved = []
            for f in findings:
                after = bool(failed_at and ok_at and f.found_at and f.found_at > ok_at)
                saved.append(Finding(engagement_id=job.engagement_id, job_id=job.id, module=module.id,
                                     target=f.target or target, title=f.title, severity=f.severity,
                                     detail=f.detail, raw_file=f.raw_file, found_at=f.found_at,
                                     after_session_expired=after))
            session.add_all(saved)
            session.commit()
            notes = []
            if saved:
                again = issues.attach(session, job.engagement_id, saved)
                if again:
                    notes.append(f"Needs triaging again: {', '.join(again)}, marked as false positive before, "
                                 f"ha{'s' if len(again) == 1 else 've'} a different finding now.")
            if services:
                self._save_services(session, job, services)
            if coverage and status == "finished" and ports_complete:
                quiet = self._mark_gone(session, job, services, coverage)
                if quiet:
                    job.parse_status = "partial"
                    notes.append(f"Not checked: {len(quiet)} service(s) found before are on hosts that didn't answer "
                                 f"this time ({', '.join(sorted({svc.host for svc in quiet})[:5])}). They may be "
                                 "blocking this machine.")
            if notes:
                job.summary = " ".join([*notes, job.summary])
                session.add(job)
                session.commit()
            if probes:
                self._save_probes(session, job, probes)
            log_activity(session, job.engagement_id, f"job {status}",
                         f"Job #{job.id} {module.name} on {target}: exit {exit_code}. {job.summary}")

        self._save_or_fail(job_id, folder, save)

    def _save_or_fail(self, job_id: int, folder: Path, save) -> None:
        """Run save(session) as one transaction, so a job is never shown as finished with some of its results
        missing. A busy database is tried again. If the results still can't be saved, the job is marked failed
        and its evidence is kept."""
        for attempt in range(1, SAVE_ATTEMPTS + 1):
            try:
                # The lock is taken before anything is written: issues.attach needs it, and another thread
                # holding it may be waiting to write.
                with issues.lock, one_transaction() as session:
                    save(session)
                return
            except Exception as exc:
                traceback.print_exc()
                busy = "locked" in str(exc) or "busy" in str(exc)
                if busy and attempt < SAVE_ATTEMPTS:
                    time.sleep(1)
                    continue
                why = "the database stayed busy" if busy else f"{type(exc).__name__}: see RunBook's log"
                error = DISK_FULL if disk_full(exc) else (
                    f"The results couldn't be saved ({why}), so none of them are shown. The raw output and "
                    f"findings.json are kept in {folder}. Run it again.")
                self._mark_failed(job_id, error)
                return

    def _execute(self, job_id: int, command: list[str], folder: Path, raw_name: str = "",
                 secret_pairs: list[tuple[str, str]] | None = None, extra_env: dict[str, str] | None = None) -> int:
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 220, 0, 0))
        env = dict(os.environ, TERM="xterm-256color", COLUMNS="220", LINES="50", **(extra_env or {}))
        try:
            proc = subprocess.Popen(command, cwd=folder, stdin=subprocess.DEVNULL, stdout=slave,
                                    stderr=slave, env=env, start_new_session=True, close_fds=True)
        except OSError as exc:
            os.close(slave)
            os.close(master)
            self._emit(job_id, f"Could not start {command[0]}: {exc}")
            with (folder / "stdout.log").open("a", encoding="utf-8") as fh:
                fh.write(f"[{datetime.now():%H:%M:%S}] Could not start: {exc}\n")
            return 127
        os.close(slave)
        with self._lock:
            self._running[job_id] = proc
            if job_id in self._stop_requested:   # Stop pressed while the tool was starting
                self._terminate(proc)
        # If anything goes wrong from here (a full disk, a locked database), the tool must not carry on: the job
        # would be marked failed and leave the running list, so nothing could stop it.
        try:
            # Record the tool's process-group leader, so an orphan can be found and stopped if RunBook is
            # restarted while it's still running (start() does this on the next boot).
            with session_scope() as session:
                job = session.get(Job, job_id)
                if job:
                    job.pid, job.pid_started = proc.pid, process_started(proc.pid)
                    session.add(job)
                    session.commit()
            self._read_output(job_id, master, folder, raw_name, secret_pairs or [], proc)
            code = proc.wait()
            if job_id in self._stop_requested:
                self._end(proc)      # not recorded as stopped until everything it started has gone
            elif self._left_behind(proc):
                # It exited, but something it started is still running, and may still be sending traffic.
                self._emit(job_id, "[RunBook] The tool left something running. It has been stopped.")
                self._end(proc)
            return code
        except BaseException:
            self._end(proc)
            raise
        finally:
            os.close(master)

    @staticmethod
    def _left_behind(proc: subprocess.Popen) -> bool:
        """Has the tool exited and left something it started running? Helpers get a second to end by themselves."""
        deadline = time.monotonic() + 1
        while _group_alive(proc):
            if time.monotonic() > deadline:
                return True
            time.sleep(0.05)
        return False

    @staticmethod
    def _end(proc: subprocess.Popen) -> None:
        """Stop a tool and wait until everything it started has gone."""
        thread = JobRunner._terminate(proc)
        if thread:
            thread.join(TERM_GRACE + 1)
        try:
            proc.wait(timeout=TERM_GRACE)
        except subprocess.TimeoutExpired:
            pass

    def _read_output(self, job_id: int, master: int, folder: Path, raw_name: str,
                     secret_pairs: list[tuple[str, str]], proc: subprocess.Popen) -> None:
        """Copy the tool's output to the live view and stdout.log (and, untouched, to raw_name) until it ends.
        Something the tool started can keep the terminal open after it, so reading also stops DRAIN_SECONDS
        after the tool itself has exited."""
        deadline = None
        splitter = LineSplitter(secret_pairs)
        raw = (folder / raw_name).open("wb") if raw_name else None
        try:
            with (folder / "stdout.log").open("a", encoding="utf-8") as log:
                def write(lines: list[str]) -> None:
                    for line in lines:
                        text = line.rstrip()
                        plain = strip_ansi(text)
                        if not plain.strip():
                            continue
                        more = len(text) - MAX_LIVE_LINE
                        self._emit(job_id, text if more <= 0 else
                                   f"{text[:MAX_LIVE_LINE]} … {more} more characters in stdout.log")
                        log.write(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {plain}\n")
                    if lines:
                        log.flush()

                while True:
                    if deadline is None and proc.poll() is not None:
                        deadline = time.monotonic() + DRAIN_SECONDS
                    if deadline is not None and time.monotonic() > deadline:
                        break
                    if not io_select.select([master], [], [], 0.5)[0]:
                        continue
                    try:
                        data = os.read(master, 65536)
                    except OSError:
                        break
                    if not data:
                        break
                    if raw:
                        raw.write(data)
                        raw.flush()
                    write(splitter.feed(data))
                write(splitter.finish())
        finally:
            if raw:
                raw.close()

    @staticmethod
    def _write_versions(folder: Path, module, options: dict[str, str], profile=None) -> None:
        lines = [f"recorded: {datetime.now():%Y-%m-%d %H:%M:%S}"]
        if profile is not None:
            how = ("Burp's session handling rules add the session (no headers sent by RunBook)" if profile.mode == "burp"
                   else "headers sent: " + ", ".join(n for n, _ in auth.parse_headers(profile.headers)))
            lines.append(f"authentication: {profile.name} ({how}); applies to {profile.applies_to}")
        cmd = module.version_command()
        if cmd:
            try:
                out = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
                text = strip_ansi((out.stdout or out.stderr).strip())
                if module.version_pattern:
                    text = "\n".join(l for l in text.splitlines() if re.search(module.version_pattern, l))
                lines.append(f"{module.binary} version:")
                lines += [f"  {line}" for line in text.splitlines()[:5]] or ["  (no output)"]
            except (OSError, subprocess.TimeoutExpired) as exc:
                lines.append(f"{module.binary} version: unavailable ({exc})")
        for name in module.input_files(options):
            path = Path(name)
            digest = sha256(path) if path.is_file() else "file not found"
            lines.append(f"input {name} sha256 {digest}")
        (folder / "versions.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    @staticmethod
    def _save_services(session, job: Job, services) -> None:
        entries = scope_entries(session, job.engagement_id)
        for data in services:
            in_scope_flag = False
            if data.url:
                try:
                    in_scope_flag = in_scope(entries, normalise(data.url))
                except ScopeError:
                    in_scope_flag = False
            existing = session.exec(select(Service).where(
                Service.engagement_id == job.engagement_id, Service.host == data.host,
                Service.port == data.port, Service.protocol == data.protocol)).first()
            svc = existing or Service(engagement_id=job.engagement_id, job_id=job.id, host=data.host,
                                      port=data.port, protocol=data.protocol)
            svc.job_id = job.id
            svc.name, svc.product, svc.version = data.name, data.product, data.version
            svc.tls, svc.url, svc.in_scope = data.tls, data.url, in_scope_flag
            svc.addresses = ", ".join(data.addresses)
            svc.method = data.method
            svc.discovered_at = datetime.now()
            svc.gone_job = None
            session.add(svc)
        session.commit()

    @staticmethod
    def _mark_gone(session, job: Job, found, coverage) -> list[Service]:
        """After a complete Nmap scan, mark the services it covered but didn't find open. coverage says which
        ports it scanned and which hosts it couldn't reach. Nothing is concluded about those: their services are
        returned, so the job can say they weren't checked."""
        try:
            scanned = parse_target(job.target)
        except ScopeError:
            return []
        quiet = []
        seen = {(s.host, s.port, s.protocol) for s in found}
        gone = []
        for svc in session.exec(select(Service).where(Service.engagement_id == job.engagement_id,
                                                      col(Service.gone_job).is_(None))):
            try:
                covered = matches(scanned, parse_target(svc.host))
            except ScopeError:
                continue
            if not covered or not coverage.covers(svc.protocol, svc.port):
                continue
            if svc.host in coverage.unreachable:
                quiet.append(svc)
            elif (svc.host, svc.port, svc.protocol) not in seen:
                svc.gone_job = job.id
                session.add(svc)
                gone.append(f"{svc.host} {svc.port}/{svc.protocol}")
        session.commit()
        if gone:
            log_activity(session, job.engagement_id, "services not seen", f"Job #{job.id} scanned but didn't find "
                         f"{len(gone)} port(s) that were open before: {', '.join(gone[:50])}"
                         + (f" and {len(gone) - 50} more" if len(gone) > 50 else ""))
        return quiet

    @staticmethod
    def _save_probes(session, job: Job, probes) -> None:
        """Record httpx results on the matching services. A live service Nmap didn't recognise as web
        (or didn't find) becomes a web service, so it's offered to the web modules if it's in scope."""
        from urllib.parse import urlsplit
        entries = scope_entries(session, job.engagement_id)
        for probe in probes:
            parts = urlsplit(probe.url)
            host = (parts.hostname or "").lower()
            if not host:
                continue
            port = parts.port or (443 if parts.scheme == "https" else 80)
            try:
                url = str(normalise(f"{parts.scheme}://{('[' + host + ']') if ':' in host else host}:{port}"))
            except ScopeError:
                continue
            svc = session.exec(select(Service).where(
                Service.engagement_id == job.engagement_id, Service.host == host,
                Service.port == port, Service.protocol == "tcp")).first()
            if svc is None:
                if not probe.live:
                    continue
                svc = Service(engagement_id=job.engagement_id, job_id=job.id, host=host, port=port,
                              name=parts.scheme)
            if probe.live:
                svc.gone_job = None
            if probe.live and (not svc.url or svc.url != url):
                svc.url, svc.tls = url, parts.scheme == "https"
            if svc.url:
                try:
                    svc.in_scope = in_scope(entries, normalise(svc.url))
                except ScopeError:
                    svc.in_scope = False
            svc.probe_live, svc.probe_status = probe.live, probe.status
            svc.probe_title, svc.probe_server, svc.probe_tech = probe.title, probe.server, probe.tech
            if probe.screenshot:   # a run without screenshots keeps the link to the last one
                svc.probe_screenshot = f"/jobs/{job.id}/files/{probe.screenshot}"
            svc.probed_at = datetime.now()
            session.add(svc)
        session.commit()


runner = JobRunner()


def free_space(folder: Path) -> int | None:
    """Free bytes on the disk that holds a folder, which may not exist yet. None if it can't be told."""
    while not folder.exists() and folder != folder.parent:
        folder = folder.parent
    try:
        return shutil.disk_usage(folder).free
    except OSError:
        return None


def fill_placeholders(part: str, values: dict[str, str]) -> str:
    for token, value in values.items():
        part = part.replace(token, value)
    return part


def auth_start_reason(profile: AuthProfile | None, engagement: Engagement, job: Job) -> str:
    """Why a queued job's authentication profile can't be used now, or ""."""
    if profile is None or profile.engagement_id != engagement.id:
        return f"its authentication profile ({job.auth_name or 'deleted'}) no longer exists"
    if not auth.covers(profile.applies_to, job.target):
        return f"{profile.name} no longer applies to {job.target}"
    if profile.mode != job.auth_mode:
        return f"{profile.name} was changed to '{auth.MODES[profile.mode]}' after the job was queued"
    return auth.unusable(profile, engagement, expired_too=False)


class SessionMonitor:
    """The logged-in checks for one job: before it starts, every few minutes while it runs, and after it
    ends. Each check is written to session-checks.jsonl and shown in the live output. The first check
    that finds the session expired records when, and stops the job if the profile says to."""

    def __init__(self, runner: JobRunner, job_id: int, profile: AuthProfile, proxy: str, folder: Path):
        self.runner, self.job_id, self.profile, self.proxy, self.folder = runner, job_id, profile, proxy, folder
        self.ok_at: datetime | None = None
        self.failed_at: datetime | None = None
        self.last_text = ""
        self.no_answer = ""      # what to tell the tester when the target stopped answering the check
        self._done = threading.Event()
        self._thread: threading.Thread | None = None

    def refused(self) -> str:
        """Why the check mustn't be sent now: the scope or the dates may have changed since the job started."""
        with session_scope() as session:
            engagement = session.get(Engagement, self.profile.engagement_id)
            return auth.check_refused(session, engagement, self.profile) if engagement else "The engagement was deleted"

    def check(self, when: str) -> bool | None:
        reason = self.refused()
        if reason:
            self.last_text = reason
            self.runner._emit(self.job_id, f"[session] {self.profile.name}: not checked. {reason}")
            return None
        result = auth.run_check(self.profile, self.proxy)
        self.last_text = result.text
        if result.ok is None and self.ok_at and not self.failed_at:
            self.no_answer = (
                f"the logged-in check got no answer after the scan (last answered {self.ok_at:%H:%M}), so the target may "
                "have stopped responding." if when == "after" else
                f"the target didn't answer the logged-in check at {result.at:%H:%M}, during the scan.")
        if result.ok:
            if not self.failed_at:
                self.ok_at = result.at
        elif result.ok is False and not self.failed_at:
            self.failed_at = result.at
        state = {True: "logged in", False: "EXPIRED", None: "no response"}[result.ok]
        line = f"[session] {result.at:%H:%M:%S} {self.profile.name}: {state} ({result.text})"
        if result.ok is False and when == "during":
            line += "; results from now on may be unauthenticated"
        self.runner._emit(self.job_id, line)
        with (self.folder / "stdout.log").open("a", encoding="utf-8") as fh:
            fh.write(f"[{result.at:%Y-%m-%d %H:%M:%S}] {line}\n")
        with (self.folder / SESSION_LOG).open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"time": result.at.isoformat(timespec="seconds"), "when": when, "ok": result.ok,
                                 "result": result.text, "url": self.profile.check_url}) + "\n")
        self._save(result)
        return result.ok

    def _save(self, result) -> None:
        """Keep the profile's status current, so new jobs with an expired session are refused."""
        if result.ok is None:
            return
        with session_scope() as session:
            profile = session.get(AuthProfile, self.profile.id)
            if profile is None:
                return
            profile.status = "ok" if result.ok else "expired"
            profile.checked_at = result.at
            profile.status_detail = f"GET {urlsplit(profile.check_url).path or '/'} → {result.text} (job #{self.job_id})"
            session.add(profile)
            session.commit()
            if result.ok is False:
                log_activity(session, profile.engagement_id, "auth session expired",
                             f"{profile.name}: found expired by job #{self.job_id} ({result.text})")

    def start(self) -> None:
        if self.profile.interval > 0:
            self._thread = threading.Thread(target=self._loop, name=f"session-check-{self.job_id}", daemon=True)
            self._thread.start()

    def _loop(self) -> None:
        while not self._done.wait(self.profile.interval * SECONDS_PER_MINUTE):
            if self.check("during") is False and self.profile.on_expiry == "stop" and not self._done.is_set():
                with self.runner._lock:
                    if self.job_id in self.runner._running:
                        self.runner._expired_stop.add(self.job_id)
                        self.runner._stop_requested.add(self.job_id)
                        proc = self.runner._running.get(self.job_id)
                        if proc:
                            self.runner._terminate(proc)
                return
            if self.failed_at:
                return     # expired: further checks would only repeat it (the final one still runs)

    def stop(self) -> None:
        self._done.set()
        if self._thread:
            self._thread.join(timeout=5)

