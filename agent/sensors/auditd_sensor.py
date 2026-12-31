"""auditd process sensor: turns execve audit records into process_exec events.

Polling /proc every few seconds misses short-lived commands (`ls`, `true`, shell
one-liners). The kernel's audit subsystem emits one record per execve call, so auditd
sees every exec no matter how fast the process exits.

This sensor tails the configured audit log file:
- starts at the end of the file by default (old lines are not replayed),
- keeps the inode + byte offset and a partial-line buffer,
- handles log rotation (rename+create or truncate),
- never parses a line without a trailing newline.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, BinaryIO

from agent.hashing import hash_file_cached
from agent.schema import Event
from agent.sensors.audit_parser import (
    FILE_TARGET_KEY,
    RecordGrouper,
    build_exec_event,
    build_file_events,
    classify_file_group,
    classify_group,
    parse_line,
)
from agent.sensors.base import Sensor
from agent.sensors.process_sensor import read_start_time

try:  # pwd is POSIX-only. auditd only runs on Linux, but tests import this on Windows.
    import pwd
except ImportError:  # pragma: no cover - Windows
    pwd = None  # type: ignore[assignment]

DEFAULT_AUDIT_LOG = "/var/log/audit/audit.log"


def read_proc_exe(pid: int) -> str | None:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None  # parent gone or not readable


def read_proc_cmdline(pid: int) -> str | None:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as handle:
            raw = handle.read()
    except OSError:
        return None
    parts = [part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part]
    return " ".join(parts) if parts else None


def uid_to_username(uid: int | None) -> str | None:
    """Map a uid to a user name; fall back to the numeric uid as a string."""
    if uid is None:
        return None
    if pwd is None:  # no passwd database (Windows): fall back to the numeric uid
        return str(uid)
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


class AuditdProcessSensor(Sensor):
    """Emits one process_exec event per successful edr_exec execve audit event."""

    def __init__(
        self,
        host: str,
        log_path: Path | str = DEFAULT_AUDIT_LOG,
        from_start: bool = False,
        *,
        emit_inventory: bool = False,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        super().__init__(host)
        self.log_path = Path(log_path)
        self.from_start = from_start
        self.emit_inventory = emit_inventory
        self._inventory_emitted = False
        self._clock = clock

        self._file: BinaryIO | None = None
        self._inode: int | None = None
        self._offset = 0
        self._buffer = b""  # bytes of an incomplete line waiting for its newline
        self._grouper = RecordGrouper()

        # Counters exposed through stats().
        self._parse_errors = 0
        self._skipped_failed_exec = 0
        self._skipped_other_key = 0

    def stats(self) -> dict[str, int]:
        return {
            "parse_errors": self._parse_errors,
            "skipped_failed_exec": self._skipped_failed_exec,
            "skipped_other_key": self._skipped_other_key,
        }

    def close(self) -> None:
        """Close the tailed log file (idempotent)."""
        handle = self._file
        self._file = None
        if handle is not None:
            handle.close()

    def __enter__(self) -> AuditdProcessSensor:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def __del__(self) -> None:
        # Best-effort safety net for callers that forget close().
        try:
            self.close()
        except Exception:
            pass

    # ---- log file handling ---------------------------------------------------------

    def _log_error(self, exc: OSError) -> PermissionError:
        return PermissionError(
            f"cannot read audit log {self.log_path}: {exc}. "
            "Run the agent with sudo -E (scripts/run_agent_root.sh) so the audit log "
            "is readable."
        )

    def _open_log(self, *, from_end: bool) -> None:
        try:
            handle = open(self.log_path, "rb")
        except OSError as exc:
            raise self._log_error(exc) from exc
        try:
            stat = os.fstat(handle.fileno())
            if from_end:
                handle.seek(0, os.SEEK_END)
        except OSError as exc:
            handle.close()
            raise self._log_error(exc) from exc
        self._file = handle
        self._inode = stat.st_ino
        self._offset = handle.tell()
        self._buffer = b""

    def _consume(self, data: bytes) -> list[str]:
        """Add bytes to the buffer and return only complete lines (newline terminated)."""
        if not data:
            return []
        self._buffer += data
        parts = self._buffer.split(b"\n")
        self._buffer = parts.pop()  # trailing bytes without newline stay for next poll
        return [part.decode("utf-8", errors="replace").rstrip("\r") for part in parts]

    def _read_from_current(self) -> list[str]:
        if self._file is None:
            return []
        self._file.seek(self._offset)
        data = self._file.read()
        self._offset = self._file.tell()
        return self._consume(data)

    def _finish_old_file(self) -> list[str]:
        """Read what was appended to the rotated-away file; drop an unfinishable tail."""
        lines = self._read_from_current()
        self._buffer = b""
        return lines

    def _read_new_lines(self) -> list[str]:
        try:
            stat = os.stat(self.log_path)
        except OSError as exc:
            raise self._log_error(exc) from exc

        if self._file is None:
            self._open_log(from_end=not self.from_start)
            return self._read_from_current()

        if stat.st_ino != self._inode:
            # Rotation (rename + new file): finish the old handle, then read new file.
            old_lines = self._finish_old_file()
            self.close()
            self._open_log(from_end=False)
            new_lines = self._read_from_current()
            return old_lines + new_lines

        if stat.st_size < self._offset:
            # Truncated in place (copytruncate): start again from the top.
            self._file.seek(0)
            self._offset = 0
            self._buffer = b""

        return self._read_from_current()

    # ---- record -> event -----------------------------------------------------------

    def _group_to_events(self, group: list[dict[str, Any]]) -> list[Event]:
        syscall = next((r for r in group if r["type"] == "SYSCALL"), None)
        if syscall is not None and syscall["fields"].get("key") == FILE_TARGET_KEY:
            status = classify_file_group(group)
            if status == "failed_file":
                self._skipped_failed_exec += 1
                return []
            if status == "incomplete":
                self._parse_errors += 1
                return []
            if status != "ok":
                self._skipped_other_key += 1
                return []
            return build_file_events(group, self.host)
        return self._group_to_exec_event(group)

    def _group_to_exec_event(self, group: list[dict[str, Any]]) -> list[Event]:
        status = classify_group(group)
        if status == "other_key":
            self._skipped_other_key += 1
            return []
        if status in ("failed_exec", "failed_file"):
            self._skipped_failed_exec += 1
            return []
        if status == "incomplete":
            self._parse_errors += 1
            return []

        syscall = next(record for record in group if record["type"] == "SYSCALL")
        fields = syscall["fields"]
        try:
            pid = int(fields["pid"])
            ppid = int(fields["ppid"])
        except (KeyError, ValueError):
            self._parse_errors += 1
            return []

        try:
            uid: int | None = int(fields["uid"])
        except (KeyError, ValueError):
            uid = None

        # Look up the live process start time with the same psutil code path as
        # ProcessSensor; if it already exited, build_exec_event falls back to the
        # audit timestamp and marks start_time_approx=True.
        start_time = read_start_time(pid)
        event = build_exec_event(
            group,
            self.host,
            user=uid_to_username(uid),
            start_time=start_time,
            start_time_approx=start_time is None,
            parent_exe=read_proc_exe(ppid),
            parent_cmdline=read_proc_cmdline(ppid),
        )
        if event is None:
            self._parse_errors += 1
            return []
        if event.process is not None:
            event.process.exe_sha256 = hash_file_cached(event.process.exe)
        return [event]

    # ---- Sensor interface ----------------------------------------------------------

    def poll(self) -> list[Event]:
        now = self._clock()
        events: list[Event] = []

        if self.emit_inventory and not self._inventory_emitted:
            from agent.sensors.process_sensor import build_startup_inventory

            self._inventory_emitted = True
            events.extend(build_startup_inventory(self.host))

        for line in self._read_new_lines():
            if not line.strip():
                continue
            try:
                record = parse_line(line)
            except (ValueError, KeyError, TypeError):
                self._parse_errors += 1
                continue
            for group in self._grouper.feed(record, now):
                events.extend(self._group_to_events(group))

        for group in self._grouper.flush_expired(now):
            events.extend(self._group_to_events(group))

        return events
