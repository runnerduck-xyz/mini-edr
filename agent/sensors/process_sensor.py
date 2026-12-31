"""Process sensor: reports processes that appeared since the previous poll.

psutil cannot notify us of new processes, so we snapshot the process table and diff the
process keys. The first poll is a baseline: the machine already runs hundreds of
processes and reporting them all would look like a fork bomb to the backend.
"""

from __future__ import annotations

import psutil

from agent.hashing import hash_file_cached
from agent.schema import Event, ProcessInfo, make_process_key, new_event, utc_now_iso
from agent.sensors.base import Sensor

# Anything the OS may refuse or that may vanish mid-read. ZombieProcess is a
# NoSuchProcess subclass, so it is covered too.
_PSUTIL_MISSES = (psutil.NoSuchProcess, psutil.AccessDenied)


def round_start_time(value: float) -> float:
    """Round to the millisecond precision used by process_key and the schema.

    Shared by the psutil and auditd process sensors so the same live process gets the
    same start_time (and therefore the same process_key) from both sources.
    """
    return round(float(value), 3)


def read_start_time(pid: int) -> float | None:
    """psutil create_time of a live process, or None if it already exited."""
    try:
        return round_start_time(psutil.Process(pid).create_time())
    except _PSUTIL_MISSES:
        return None


def read_exe(proc: psutil.Process) -> str | None:
    try:
        return proc.exe() or None
    except _PSUTIL_MISSES:
        return None


def read_cmdline(proc: psutil.Process) -> str | None:
    """Command line as one string, because the schema stores a string, not a list."""
    try:
        parts = proc.cmdline()
    except _PSUTIL_MISSES:
        return None
    return " ".join(parts) if parts else None


def read_user(proc: psutil.Process) -> tuple[str | None, int | None]:
    try:
        name = proc.username()
    except _PSUTIL_MISSES:
        return None, None
    try:
        uid: int | None = proc.uids().real
    except AttributeError:
        # Windows processes have no POSIX uid; the schema allows uid=None.
        uid = None
    except _PSUTIL_MISSES:
        uid = None
    return name, uid


def read_parent(ppid: int) -> tuple[str | None, str | None]:
    """(exe, cmdline) of the parent process. The parent may already be gone."""
    try:
        parent = psutil.Process(ppid)
        return read_exe(parent), read_cmdline(parent)
    except _PSUTIL_MISSES:
        return None, None


class ProcessSensor(Sensor):
    """Emits one process_exec event per newly seen process instance."""

    def __init__(self, host: str) -> None:
        super().__init__(host)
        self._seen: set[str] = set()
        self._baselined = False

    def poll(self) -> list[Event]:
        events: list[Event] = []
        keys_now: set[str] = set()

        for proc in psutil.process_iter(["pid", "create_time"]):
            try:
                raw_start_time = proc.info["create_time"]
                if raw_start_time is None:  # kernel thread, no creation time
                    continue
                start_time = round_start_time(raw_start_time)
                key = make_process_key(self.host, proc.pid, start_time)
            except _PSUTIL_MISSES:
                continue

            keys_now.add(key)
            if not self._baselined or key in self._seen:
                continue

            event = self._build_event(proc, start_time)
            if event is not None:
                events.append(event)

        # Add after the loop so a process seen here is never reported twice, even if
        # it died before we could read its details (we simply lose that event).
        self._seen |= keys_now
        self._baselined = True
        return events

    def _build_event(self, proc: psutil.Process, start_time: float) -> Event | None:
        try:
            ppid = proc.ppid()
            parent_exe, parent_cmdline = read_parent(ppid)
            user, uid = read_user(proc)
            exe = read_exe(proc)
            info = ProcessInfo(
                pid=proc.pid,
                ppid=ppid,
                start_time=start_time,
                exe=exe,
                cmdline=read_cmdline(proc),
                user=user,
                uid=uid,
                parent_exe=parent_exe,
                parent_cmdline=parent_cmdline,
                exe_sha256=hash_file_cached(exe),
            )
        except _PSUTIL_MISSES:
            return None  # the process exited between listing it and reading it

        return new_event(self.host, "process_exec", source="psutil", process=info)


def build_startup_inventory(host: str, *, ts: str | None = None) -> list[Event]:
    """Snapshot of every process already running when the agent starts.

    Emitted once in auditd mode: audit rules only see execs that happen after they load,
    so without this snapshot already-running long-lived processes (a web server, a
    backdoor) would be invisible to later parent/lineage enrichment. Kernel threads
    (no exe, or ppid == 2) are skipped.
    """
    timestamp = ts or utc_now_iso()
    events: list[Event] = []
    for proc in psutil.process_iter(["pid", "ppid", "create_time"]):
        try:
            raw_start = proc.info["create_time"]
            if raw_start is None:
                continue
            pid = proc.pid
            ppid = proc.info["ppid"] if proc.info["ppid"] is not None else proc.ppid()
            if ppid == 2:
                continue
            exe = read_exe(proc)
            if not exe:
                continue
            start_time = round_start_time(raw_start)
            parent_exe, parent_cmdline = read_parent(ppid) if ppid and ppid != 1 else (None, None)
            user, uid = read_user(proc)
            info = ProcessInfo(
                pid=pid,
                ppid=ppid or 0,
                start_time=start_time,
                exe=exe,
                cmdline=read_cmdline(proc),
                user=user,
                uid=uid,
                parent_exe=parent_exe,
                parent_cmdline=parent_cmdline,
                preexisting=True,
                exe_sha256=hash_file_cached(exe),
            )
        except _PSUTIL_MISSES:
            continue
        events.append(new_event(host, "process_exec", ts=timestamp, source="psutil", process=info))
    return events
