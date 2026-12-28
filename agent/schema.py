"""Event schema of mini-edr: SPEC.md section 4, schema_version "1.3".

One Event describes one thing that happened on one host at one moment.
Exactly one of `process` / `net` / `file` / `auth` is filled, and `type` says which.
Do not change these field names without updating SPEC.md first.

Schema 1.1 added the optional `source` on every event and
`process.start_time_approx`. Schema 1.2 adds optional `process.preexisting` and
`process.exe_sha256`. Schema 1.3 adds optional `process.truncated` (set when the
agent truncated cmdline/exe/path to 8192 chars). Older events ("1.0", "1.1", "1.2")
stay valid; new events are "1.3".

Field values that the OS refuses to reveal (e.g. AccessDenied) are None, not "".
That way a consumer can tell "unknown" apart from "empty".
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from agent.normalizer import normalize_event

SCHEMA_VERSION = "1.3"

EventType = Literal["process_exec", "net_connect", "file_change", "auth"]
SchemaVersion = Literal["1.0", "1.1", "1.2", "1.3"]
EventSource = Literal["psutil", "auditd"]
FileOp = Literal["create", "modify", "delete", "rename"]
Proto = Literal["tcp", "udp"]
Direction = Literal["inbound", "outbound", "unknown"]

# "2026-12-14T15:04:05.123Z": exactly what SPEC.md asks for.
_TS_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")


class ProcessInfo(BaseModel):
    """Payload of a process_exec event."""

    model_config = ConfigDict(extra="forbid")

    pid: int = Field(ge=0)
    ppid: int = Field(ge=0)
    start_time: float = Field(ge=0, description="process creation time, epoch seconds")
    # True when start_time is the exec timestamp because /proc/<pid> was already gone.
    start_time_approx: bool = False
    exe: str | None = None
    cmdline: str | None = None
    user: str | None = None
    uid: int | None = None
    parent_exe: str | None = None
    parent_cmdline: str | None = None
    # Schema 1.2: process was already running when the agent started (inventory snapshot).
    preexisting: bool = False
    # Schema 1.2: sha256 of the executable file, when readable and <= 100 MB.
    exe_sha256: str | None = None
    # Schema 1.3: some process string field was truncated to 8192 chars.
    truncated: bool = False


class NetInfo(BaseModel):
    """Payload of a net_connect event."""

    model_config = ConfigDict(extra="forbid")

    pid: int = Field(ge=0)
    process_start_time: float = Field(ge=0)
    src_ip: str
    src_port: int = Field(ge=0, le=65535)
    dst_ip: str
    dst_port: int = Field(ge=0, le=65535)
    proto: Proto
    direction: Direction


class FileInfo(BaseModel):
    """Payload of a file_change event."""

    model_config = ConfigDict(extra="forbid")

    pid: int = Field(ge=0)
    path: str
    op: FileOp


class AuthInfo(BaseModel):
    """Payload of an auth event. src_ip is None for local logins (su, sudo)."""

    model_config = ConfigDict(extra="forbid")

    user: str
    method: str
    success: bool
    src_ip: str | None = None


class Event(BaseModel):
    """A single normalized telemetry event."""

    model_config = ConfigDict(extra="forbid")

    schema_version: SchemaVersion = SCHEMA_VERSION
    event_id: str
    host: str = Field(min_length=1)
    ts: str
    type: EventType
    source: EventSource | None = None
    process: ProcessInfo | None = None
    net: NetInfo | None = None
    file: FileInfo | None = None
    auth: AuthInfo | None = None

    @field_validator("event_id")
    @classmethod
    def _is_uuid4(cls, value: str) -> str:
        parsed = uuid.UUID(value)  # raises ValueError -> pydantic validation error
        if parsed.version != 4:
            raise ValueError("event_id must be a uuid4")
        return value

    @field_validator("ts")
    @classmethod
    def _is_iso_utc_ms(cls, value: str) -> str:
        if not _TS_PATTERN.match(value):
            raise ValueError("ts must look like 2026-12-14T15:04:05.123Z (UTC, milliseconds)")
        try:
            # The regex accepts impossible dates such as month 13; strptime catches them.
            datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
        except ValueError as exc:
            raise ValueError(f"ts is not a real date: {value}") from exc
        return value

    @model_validator(mode="after")
    def _exactly_one_object(self) -> Event:
        """`type` and the payload must agree: one object filled, the other three None."""
        expected = _TYPE_TO_FIELD[self.type]
        for name in _TYPE_TO_FIELD.values():
            value = getattr(self, name)
            if name == expected and value is None:
                raise ValueError(f"type={self.type!r} requires the '{name}' object")
            if name != expected and value is not None:
                raise ValueError(f"type={self.type!r} must not set the '{name}' object")
        return self


# type value -> name of the object that carries its payload.
_TYPE_TO_FIELD: dict[str, str] = {
    "process_exec": "process",
    "net_connect": "net",
    "file_change": "file",
    "auth": "auth",
}


def utc_now_iso() -> str:
    """Current time in the schema format (UTC, milliseconds, trailing Z)."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def make_process_key(host: str, pid: int, start_time: float) -> str:
    """Stable identity of one process instance: "{host}:{pid}:{start_time}".

    PIDs are reused after a process exits, so a bare pid can point at two different
    programs over time. The start time separates them. It is formatted with a fixed
    precision so the key never depends on how the platform prints floats.
    """
    return f"{host}:{pid}:{start_time:.3f}"


def event_process_key(event: Event) -> str | None:
    """process_key carried by an event, or None when the event has no process identity.

    process and net events carry a start time; file and auth events do not (SPEC.md
    section 4), so they cannot form a process_key yet.
    """
    if event.process is not None:
        return make_process_key(event.host, event.process.pid, event.process.start_time)
    if event.net is not None:
        return make_process_key(event.host, event.net.pid, event.net.process_start_time)
    return None


def new_event(
    host: str,
    type: EventType,
    *,
    ts: str | None = None,
    source: EventSource | None = None,
    **objects: Any,
) -> Event:
    """Build an Event, filling the boilerplate (id, timestamp, version).

    Sensors only supply the payload, e.g. new_event(host, "process_exec", process=info).
    `ts` lets the auditd sensor keep the timestamp auditd recorded; default is now.
    """
    event = Event(
        event_id=str(uuid.uuid4()),
        host=host,
        ts=ts if ts is not None else utc_now_iso(),
        type=type,
        source=source,
        **objects,
    )
    return normalize_event(event)
