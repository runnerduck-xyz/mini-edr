"""Pure parser for auditd log lines (no file or /proc I/O, easy to test).

One auditd event is several lines that share (timestamp, serial):
  type=SYSCALL msg=audit(1766000000.123:1000): ... key="edr_exec"
  type=EXECVE  msg=audit(1766000000.123:1000): argc=2 a0="ls" a1="-la"
  type=CWD     msg=audit(1766000000.123:1000): cwd="/home/user"
  type=PATH    msg=audit(1766000000.123:1000): item=0 name="/usr/bin/ls" ...
  type=PROCTITLE msg=audit(1766000000.123:1000): proctitle=...
auditd may also emit a type=EOE line, but older/configured setups do not, so grouping
must also complete on a serial change or after 300 ms without new records.

Values auditd does not trust (arguments, exe, comm, cwd, PATH name) are either
double-quoted or, when they contain spaces/control characters, hex-encoded without
quotes. Unquoted values are therefore decoded as hex for those fields only; plain
numeric/flag fields such as pid=1234 stay as text.
"""

from __future__ import annotations

import re
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable, Sequence
from datetime import datetime, timezone
from typing import Any, Literal

from agent.schema import Event, FileInfo, FileOp, ProcessInfo, new_event

GROUP_TIMEOUT_SECONDS = 0.300
TARGET_KEY = "edr_exec"
FILE_TARGET_KEY = "edr_file"

_HEADER_RE = re.compile(
    r"^type=(\S+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s*(.*)$"
)
_ARG_KEY_RE = re.compile(r"^a\d+(?:\[\d+\])?$")
_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")

# Only these fields carry untrusted strings that auditd hex-encodes when unquoted.
_HEX_TEXT_FIELDS = {"exe", "comm", "cwd", "name", "proctitle"}

GroupStatus = Literal["ok", "failed_exec", "failed_file", "other_key", "incomplete"]


def _decode_hex(value: str) -> str:
    """Decode an audit hex string; leave values that are not valid hex untouched."""
    if len(value) == 0 or len(value) % 2 != 0 or not _HEX_RE.match(value):
        return value
    try:
        return bytes.fromhex(value).decode("utf-8", errors="replace")
    except ValueError:
        return value


def _tokenize(body: str) -> list[tuple[str, str, bool]]:
    """Split `key=value key2="quoted value"` into (key, value, was_quoted) triples."""
    tokens: list[tuple[str, str, bool]] = []
    i = 0
    n = len(body)

    while i < n:
        while i < n and body[i].isspace():
            i += 1
        if i >= n:
            break

        eq = body.find("=", i)
        if eq == -1:
            raise ValueError(f"expected key=value near {body[i:i + 40]!r}")
        key = body[i:eq]
        if not key or any(ch.isspace() for ch in key):
            raise ValueError(f"malformed key near {body[i:i + 40]!r}")
        i = eq + 1

        if i < n and body[i] == '"':
            i += 1
            chars: list[str] = []
            while i < n and body[i] != '"':
                if body[i] == "\\" and i + 1 < n:
                    chars.append(body[i + 1])
                    i += 2
                else:
                    chars.append(body[i])
                    i += 1
            if i >= n:
                raise ValueError(f"unterminated quoted value for {key}")
            i += 1  # closing quote
            tokens.append((key, "".join(chars), True))
        else:
            start = i
            while i < n and not body[i].isspace():
                i += 1
            tokens.append((key, body[start:i], False))

    return tokens


def parse_line(line: str) -> dict[str, Any]:
    """Parse one audit log line into {type, ts, serial, fields}.

    Raises ValueError on lines that do not look like an audit record.
    """
    match = _HEADER_RE.match(line.strip())
    if match is None:
        raise ValueError(f"not an audit record: {line[:80]!r}")

    record_type, ts_text, serial_text, body = match.groups()
    fields: dict[str, str] = {}
    for key, value, quoted in _tokenize(body):
        if not quoted and (key in _HEX_TEXT_FIELDS or _ARG_KEY_RE.match(key)):
            value = _decode_hex(value)
        fields[key] = value

    return {
        "type": record_type,
        "ts": float(ts_text),
        "serial": int(serial_text),
        "fields": fields,
    }


def exec_args(execve_fields: dict[str, str]) -> list[str]:
    """Rebuild argv from EXECVE fields: a0..aN plus split fragments a1[0], a1[1]...

    auditd splits an argument longer than its buffer into aN[0], aN[1], ... and adds
    aN_len with the total byte length. Fragments are concatenated in index order.
    """
    argc: int | None = None
    if "argc" in execve_fields:
        try:
            argc = int(execve_fields["argc"])
        except ValueError:
            argc = None

    args: list[str] = []
    index = 0
    while True:
        if argc is not None and index >= argc:
            break

        base = f"a{index}"
        fragments: list[tuple[int, str]] = []
        for key, value in execve_fields.items():
            fragment = re.fullmatch(rf"a{index}\[(\d+)\]", key)
            if fragment is not None:
                fragments.append((int(fragment.group(1)), value))
        fragments.sort()

        if base in execve_fields:
            args.append(execve_fields[base])
        elif fragments:
            args.append("".join(value for _, value in fragments))
        else:
            break
        index += 1

    return args


def _find_record(group: Sequence[dict[str, Any]], record_type: str) -> dict[str, Any] | None:
    for record in group:
        if record["type"] == record_type:
            return record
    return None


def classify_group(group: Sequence[dict[str, Any]]) -> GroupStatus:
    """Why a group should be skipped, or "ok" if it is an execve we care about."""
    syscall = _find_record(group, "SYSCALL")
    if syscall is None:
        return "incomplete"
    fields = syscall["fields"]
    if fields.get("key") != TARGET_KEY:
        return "other_key"
    if fields.get("success") != "yes":
        return "failed_exec"
    if _find_record(group, "EXECVE") is None:
        return "incomplete"
    return "ok"


def audit_ts_to_iso(ts: float) -> str:
    """Audit epoch seconds -> schema timestamp (UTC, milliseconds, trailing Z)."""
    total_ms = round(ts * 1000)
    seconds, millis = divmod(total_ms, 1000)
    dt = datetime.fromtimestamp(seconds, tz=timezone.utc).replace(microsecond=millis * 1000)
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def build_exec_event(
    group: Sequence[dict[str, Any]],
    host: str = "test-host",
    *,
    user: str | None = None,
    start_time: float | None = None,
    start_time_approx: bool = False,
    parent_exe: str | None = None,
    parent_cmdline: str | None = None,
) -> Event | None:
    """Turn one grouped audit event into a process_exec Event (None if not ours/failed).

    The sensor supplies OS lookups (user name, /proc parent, live process start time)
    so this function stays pure and testable. If start_time is None (process already
    gone), the audit event timestamp is used and start_time_approx becomes True.
    """
    if classify_group(group) != "ok":
        return None

    syscall = _find_record(group, "SYSCALL")
    execve = _find_record(group, "EXECVE")
    assert syscall is not None and execve is not None  # guaranteed by classify_group
    fields = syscall["fields"]

    pid = _parse_int(fields.get("pid"))
    ppid = _parse_int(fields.get("ppid"))
    if pid is None or ppid is None:
        return None

    uid = _parse_int(fields.get("uid"))
    args = exec_args(execve["fields"])
    cmdline = " ".join(args) if args else None

    if start_time is None:
        # Process exited before we read the audit line: /proc/<pid> is gone.
        start_time = round(float(syscall["ts"]), 3)
        start_time_approx = True

    info = ProcessInfo(
        pid=pid,
        ppid=ppid,
        start_time=start_time,
        start_time_approx=start_time_approx,
        exe=fields.get("exe"),
        cmdline=cmdline,
        user=user,
        uid=uid,
        parent_exe=parent_exe,
        parent_cmdline=parent_cmdline,
    )
    return new_event(
        host,
        "process_exec",
        ts=audit_ts_to_iso(syscall["ts"]),
        source="auditd",
        process=info,
    )


def _group_is_ready(records: Sequence[dict[str, Any]]) -> bool:
    """A group has the records needed to build its event (so a serial change can close it).

    Why not close on every serial change: two processes can interleave records in the
    log (A SYSCALL, B SYSCALL, A EXECVE, B EXECVE). Closing a half-read group on the
    first different serial would lose both events.
    """
    syscall = _find_record(records, "SYSCALL")
    if syscall is None:
        return False
    key = syscall["fields"].get("key")
    if key == TARGET_KEY:
        return _find_record(records, "EXECVE") is not None
    if key == FILE_TARGET_KEY:
        return _find_record(records, "PATH") is not None
    return _find_record(records, "EXECVE") is not None


class RecordGrouper:
    """Stateful grouper for a stream of parsed audit records.

    A group is complete when:
    - its type=EOE record arrives,
    - a record with a different serial arrives and the previous group is ready,
    - 300 ms pass without a new record for that group.
    """

    def __init__(self, timeout: float = GROUP_TIMEOUT_SECONDS) -> None:
        self.timeout = timeout
        # key = (ts, serial); OrderedDict keeps insertion order for deterministic output.
        self._groups: OrderedDict[tuple[float, int], dict[str, Any]] = OrderedDict()

    def _pop(self, key: tuple[float, int]) -> list[dict[str, Any]]:
        return self._groups.pop(key)["records"]

    def feed(self, record: dict[str, Any], now: float) -> list[list[dict[str, Any]]]:
        completed = self.flush_expired(now)
        key = (record["ts"], record["serial"])
        serial = record["serial"]

        # Close ready groups of other serials (normal contiguous log order).
        if key not in self._groups:
            for other_key in list(self._groups):
                if other_key[1] != serial and _group_is_ready(self._groups[other_key]["records"]):
                    completed.append(self._pop(other_key))

        group = self._groups.setdefault(key, {"records": [], "last": now})
        group["records"].append(record)
        group["last"] = now

        if record["type"] == "EOE":
            completed.append(self._pop(key))

        return completed

    def flush_expired(self, now: float) -> list[list[dict[str, Any]]]:
        expired: list[list[dict[str, Any]]] = []
        for key in list(self._groups):
            if now - self._groups[key]["last"] >= self.timeout:
                expired.append(self._pop(key))
        return expired

    def flush_all(self) -> list[list[dict[str, Any]]]:
        groups = [self._pop(key) for key in list(self._groups)]
        return groups


def group_records(
    records: Iterable[dict[str, Any]],
    *,
    timeout: float = GROUP_TIMEOUT_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> list[list[dict[str, Any]]]:
    """Group a batch of parsed records (used by tests and the M3 notebook).

    The sensor uses RecordGrouper directly so groups survive across polls; this helper
    feeds a whole sequence and flushes what is left at the end.
    """
    grouper = RecordGrouper(timeout)
    completed: list[list[dict[str, Any]]] = []
    for record in records:
        completed.extend(grouper.feed(record, clock()))
    completed.extend(grouper.flush_expired(clock()))
    completed.extend(grouper.flush_all())
    return completed


def classify_file_group(group: Sequence[dict[str, Any]]) -> GroupStatus:
    """Why a group should be skipped, or "ok" if it is a watched file event."""
    syscall = _find_record(group, "SYSCALL")
    if syscall is None:
        return "incomplete"
    fields = syscall["fields"]
    if fields.get("key") != FILE_TARGET_KEY:
        return "other_key"
    if fields.get("success") != "yes":
        return "failed_file"
    paths = [
        r for r in group
        if r["type"] == "PATH" and r["fields"].get("nametype") != "PARENT"
    ]
    if not paths:
        return "incomplete"
    return "ok"


def build_file_events(group: Sequence[dict[str, Any]], host: str = "test-host") -> list[Event]:
    """Turn one grouped edr_file audit event into file_change Event(s).

    auditd marks a PATH record with nametype CREATE, DELETE, NORMAL, or PARENT.
    PARENT is the containing directory, not the changed file, so it is skipped.
    A rename shows up as a DELETE of the old name plus a CREATE of the new name in the
    same group; that becomes one event on the new path with op=rename.
    """
    if classify_file_group(group) != "ok":
        return []
    syscall = _find_record(group, "SYSCALL")
    assert syscall is not None
    fields = syscall["fields"]
    pid = _parse_int(fields.get("pid"))
    if pid is None:
        return []
    timestamp = audit_ts_to_iso(syscall["ts"])

    paths: list[tuple[str, str]] = []
    for record in group:
        if record["type"] != "PATH":
            continue
        path_fields = record["fields"]
        nametype = path_fields.get("nametype", "NORMAL")
        if nametype == "PARENT":
            continue
        name = path_fields.get("name")
        if not name:
            continue
        paths.append((name, nametype))

    if not paths:
        return []

    events: list[Event] = []
    nametypes = {nametype for _, nametype in paths}
    if "CREATE" in nametypes and "DELETE" in nametypes:
        # Rename: keep the destination path; the old name was the source.
        target = next(name for name, nametype in paths if nametype == "CREATE")
        entries: list[tuple[str, FileOp]] = [(target, "rename")]
    else:
        op_map: dict[str, FileOp] = {"CREATE": "create", "DELETE": "delete"}
        entries = [(name, op_map.get(nametype, "modify")) for name, nametype in paths]

    for path, op in entries:
        info = FileInfo(pid=pid, path=path, op=op)
        events.append(
            new_event(host, "file_change", ts=timestamp, source="auditd", file=info)
        )
    return events
