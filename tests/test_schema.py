"""Tests for the Event schema (SPEC.md section 4).

Rules covered: boilerplate fields, the exactly-one-payload rule, and strict typing.
"""

from __future__ import annotations

import uuid

import pytest
from pydantic import ValidationError

from agent.normalizer import MAX_EVENT_STRING_CHARS
from agent.schema import Event, make_process_key, new_event, utc_now_iso

HOST = "test-host"


def process_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "pid": 4242,
        "ppid": 1,
        "start_time": 1_700_000_000.5,
        "exe": "/usr/bin/sleep",
        "cmdline": "sleep 5",
        "user": "tester",
        "uid": 1000,
        "parent_exe": "/usr/bin/bash",
        "parent_cmdline": "bash -l",
    }
    payload.update(overrides)
    return payload


def event_kwargs(**overrides: object) -> dict[str, object]:
    """Valid process_exec event arguments, with optional overrides for invalid cases."""
    kwargs: dict[str, object] = {
        "event_id": str(uuid.uuid4()),
        "host": HOST,
        "ts": utc_now_iso(),
        "type": "process_exec",
        "process": process_payload(),
    }
    kwargs.update(overrides)
    return kwargs


def test_valid_process_event() -> None:
    event = Event(**event_kwargs())

    assert event.schema_version == "1.3"
    assert event.type == "process_exec"
    assert event.process is not None
    assert event.net is None and event.file is None and event.auth is None
    assert uuid.UUID(event.event_id).version == 4


def test_new_event_fills_boilerplate() -> None:
    event = new_event(HOST, "process_exec", process=process_payload())

    assert event.schema_version == "1.3"
    assert uuid.UUID(event.event_id).version == 4
    assert event.ts.endswith("Z") and len(event.ts) == 24  # 2026-12-14T15:04:05.123Z
    assert event.host == HOST


@pytest.mark.parametrize(
    ("event_type", "payload_name", "payload"),
    [
        (
            "net_connect",
            "net",
            {
                "pid": 4242,
                "process_start_time": 1_700_000_000.5,
                "src_ip": "10.0.0.5",
                "src_port": 51234,
                "dst_ip": "93.184.216.34",
                "dst_port": 443,
                "proto": "tcp",
                "direction": "outbound",
            },
        ),
        ("file_change", "file", {"pid": 4242, "path": "/tmp/x.sh", "op": "create"}),
        (
            "auth",
            "auth",
            {"user": "root", "method": "ssh", "success": False, "src_ip": "10.0.0.9"},
        ),
    ],
)
def test_valid_payloads_for_every_type(event_type: str, payload_name: str, payload: dict) -> None:
    kwargs = event_kwargs(type=event_type, process=None)
    kwargs[payload_name] = payload

    event = Event(**kwargs)

    assert getattr(event, payload_name) is not None
    # Every other payload object stays empty.
    others = {"process", "net", "file", "auth"} - {payload_name}
    assert all(getattr(event, name) is None for name in others)


def test_make_process_key_is_stable_and_readable() -> None:
    assert make_process_key("web01", 4242, 1_700_000_000.5) == "web01:4242:1700000000.500"
    # Fixed precision: the same process always yields the same string.
    assert make_process_key("web01", 4242, 1_700_000_000.5) == make_process_key(
        "web01", 4242, 1_700_000_000.500001
    )
    # Different pid or host -> different identity.
    assert make_process_key("web01", 4242, 1.0) != make_process_key("web01", 4243, 1.0)
    assert make_process_key("web01", 4242, 1.0) != make_process_key("web02", 4242, 1.0)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"process": None}, "requires the 'process' object"),
        ({"type": "net_connect"}, "must not set the 'process' object"),
        (
            {
                "net": {
                    "pid": 1,
                    "process_start_time": 1.0,
                    "src_ip": "10.0.0.1",
                    "src_port": 1,
                    "dst_ip": "10.0.0.2",
                    "dst_port": 2,
                    "proto": "tcp",
                    "direction": "outbound",
                }
            },
            "must not set the 'net' object",
        ),
        ({"schema_version": "2.0"}, "Input should be '1.0', '1.1', '1.2' or '1.3'"),
        ({"type": "dns_query"}, "Input should be"),
        ({"host": ""}, "at least 1 character"),
        ({"event_id": "not-a-uuid"}, "uuid"),
        ({"event_id": str(uuid.uuid1())}, "uuid4"),
        ({"ts": "2026-12-14T15:04:05Z"}, "milliseconds"),
        ({"ts": "2026-13-14T15:04:05.123Z"}, "not a real date"),
        ({"process": process_payload(pid=-1)}, "greater than or equal to 0"),
        ({"process": process_payload(uid="root")}, "valid integer"),
        ({"surprise": 1}, "Extra inputs are not permitted"),
    ],
)
def test_invalid_events_are_rejected(overrides: dict, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        Event(**{**event_kwargs(), **overrides})


def test_schema_1_1_fields_defaults_and_old_1_0_accepted() -> None:
    event = new_event(HOST, "process_exec", process=process_payload(), source="auditd")
    assert event.schema_version == "1.3"
    assert event.source == "auditd"
    assert event.process is not None and event.process.start_time_approx is False

    # 1.0 events from older agents stay valid and have no source.
    old = Event(**event_kwargs(schema_version="1.0"))
    assert old.schema_version == "1.0"
    assert old.source is None
    assert old.process is not None and old.process.start_time_approx is False

    approx = Event(**event_kwargs(process=process_payload(start_time_approx=True)))
    assert approx.process is not None and approx.process.start_time_approx is True

    with pytest.raises(ValidationError, match="Input should be 'psutil' or 'auditd'"):
        Event(**event_kwargs(source="auditd-agent"))


def test_schema_1_3_normalizer_truncates_and_flags_truncated() -> None:
    long_text = "A" * (MAX_EVENT_STRING_CHARS + 100)
    event = new_event(
        HOST,
        "process_exec",
        process=process_payload(cmdline=long_text, exe=long_text, parent_exe=long_text),
    )
    assert event.process is not None
    assert len(event.process.cmdline or "") == MAX_EVENT_STRING_CHARS
    assert len(event.process.exe or "") == MAX_EVENT_STRING_CHARS
    assert len(event.process.parent_exe or "") == MAX_EVENT_STRING_CHARS
    assert event.process.truncated is True

    short = new_event(HOST, "process_exec", process=process_payload())
    assert short.process is not None and short.process.truncated is False

    file_event = new_event(
        HOST, "file_change", file={"pid": 1, "path": long_text, "op": "create"}
    )
    assert file_event.file is not None
    assert len(file_event.file.path) == MAX_EVENT_STRING_CHARS

    # Older schema versions still parse and default truncated to False.
    old = Event(**event_kwargs(schema_version="1.2"))
    assert old.schema_version == "1.2"
    assert old.process is not None and old.process.truncated is False
