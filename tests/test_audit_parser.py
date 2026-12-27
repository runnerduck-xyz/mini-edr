"""audit_parser tests: line syntax, hex decoding, split args, grouping, event build."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent.sensors.audit_parser import (
    RecordGrouper,
    audit_ts_to_iso,
    build_exec_event,
    classify_group,
    exec_args,
    group_records,
    parse_line,
)

FIXTURES = Path(__file__).parent / "fixtures" / "audit"
LONG_ARG = "long_" + "a" * 150 + " " + "b" * 150


def lines(name: str) -> list[str]:
    return (FIXTURES / name).read_text(encoding="utf-8").splitlines()


def records(name: str) -> list[dict]:
    return [parse_line(line) for line in lines(name) if line.strip()]


def test_parse_line_handles_key_value_quotes_and_header() -> None:
    record = parse_line(lines("simple_exec.log")[0])

    assert record["type"] == "SYSCALL"
    assert record["ts"] == pytest.approx(1766000000.123)
    assert record["serial"] == 1000
    fields = record["fields"]
    assert fields["pid"] == "5678"
    assert fields["ppid"] == "1234"
    assert fields["uid"] == "1000"
    assert fields["success"] == "yes"
    assert fields["key"] == "edr_exec"
    assert fields["exe"] == "/usr/bin/ls"
    assert fields["comm"] == "ls"
    assert fields["arch"] == "c000003e"  # non-text field is not hex-decoded


def test_parse_line_decodes_hex_fields_and_quoted_values() -> None:
    parsed = records("hex_encoded.log")
    syscall = parsed[0]["fields"]
    execve = parsed[1]["fields"]
    cwd = parsed[2]["fields"]
    path = parsed[3]["fields"]

    assert syscall["comm"] == "cat"
    assert syscall["exe"] == "/bin/cat"
    assert execve["a0"] == "cat"
    assert execve["a1"] == "hello world"  # space forced auditd to hex-encode
    assert execve["a2"] == "/etc/passwd"
    assert cwd["cwd"] == "/tmp"
    assert path["name"] == "/bin/cat"
    assert syscall["key"] == "edr_exec"  # key is not treated as hex


def test_long_split_argument_is_reassembled() -> None:
    parsed = records("long_split.log")
    execve = parsed[1]["fields"]

    assert execve["a1_len"] == str(len(LONG_ARG))
    assert {"a1[0]", "a1[1]", "a1[2]"} <= set(execve)
    assert exec_args(execve) == ["bash", LONG_ARG]

    event = build_exec_event(parsed)
    assert event is not None and event.process is not None
    assert event.process.cmdline == f"bash {LONG_ARG}"


def test_parse_line_rejects_malformed_lines() -> None:
    with pytest.raises(ValueError, match="not an audit record"):
        parse_line("this is not audit output")
    with pytest.raises(ValueError, match="not an audit record"):
        parse_line('type=SYSCALL msg=something-else key="edr_exec"')
    with pytest.raises(ValueError, match="unterminated"):
        parse_line('type=EXECVE msg=audit(1.000:1): a0="broken')


def test_interleaved_serials_stay_in_separate_groups() -> None:
    groups = group_records(records("two_serials.log"))

    by_serial = {group[0]["serial"]: group for group in groups}
    assert set(by_serial) == {2001, 2002}
    assert {record["type"] for record in by_serial[2001]} == {"SYSCALL", "EXECVE", "CWD", "PATH"}
    assert {record["type"] for record in by_serial[2002]} == {"SYSCALL", "EXECVE", "PATH"}

    event_a = build_exec_event(by_serial[2001])
    event_b = build_exec_event(by_serial[2002])
    assert event_a is not None and event_b is not None
    assert event_a.process is not None and event_a.process.pid == 4001
    assert event_a.process.cmdline == "echo from_a"
    assert event_a.process.exe == "/usr/bin/echo"
    assert event_b.process is not None and event_b.process.pid == 4002
    assert event_b.process.cmdline == "uname -a from_b"


def test_group_completed_by_serial_change() -> None:
    parsed = records("serial_change.log")
    grouper = RecordGrouper()

    completed = []
    for record in parsed:
        completed.extend(grouper.feed(record, now=1.0))

    # First event completed as soon as serial 3102 arrived (3rd record).
    assert [group[0]["serial"] for group in completed] == [3101]
    assert [group[0]["serial"] for group in grouper.flush_all()] == [3102]


def test_group_completed_by_eoe() -> None:
    parsed = records("with_eoe.log")
    grouper = RecordGrouper()

    assert grouper.feed(parsed[0], now=1.0) == []
    assert grouper.feed(parsed[1], now=1.0) == []
    completed = grouper.feed(parsed[2], now=1.0)

    assert len(completed) == 1
    assert [record["type"] for record in completed[0]] == ["SYSCALL", "EXECVE", "EOE"]
    assert grouper.flush_all() == []


def test_group_completed_by_timeout() -> None:
    parsed = records("simple_exec.log")
    grouper = RecordGrouper(timeout=0.3)

    assert grouper.feed(parsed[0], now=10.0) == []
    assert grouper.feed(parsed[1], now=10.1) == []
    assert grouper.flush_expired(now=10.39) == []
    expired = grouper.flush_expired(now=10.41)

    assert len(expired) == 1
    assert [record["type"] for record in expired[0]] == ["SYSCALL", "EXECVE"]
    assert grouper.flush_all() == []

    # group_records accepts a clock too: a 0.35 s gap starts a new group.
    ticks = iter([0.0, 0.1, 0.41, 0.41])  # one per record + final flush_expired call
    split = group_records(parsed[:2] + parsed[:1], clock=lambda: next(ticks))
    assert len(split) == 2
    assert len(split[0]) == 2 and len(split[1]) == 1


def test_build_event_maps_all_fields_and_uses_audit_timestamp() -> None:
    group = records("simple_exec.log")
    assert classify_group(group) == "ok"

    event = build_exec_event(
        group,
        "host-a",
        user="alice",
        start_time=1700000000.5,
        parent_exe="/usr/bin/bash",
        parent_cmdline="bash -l",
    )

    assert event is not None
    assert event.type == "process_exec"
    assert event.source == "auditd"
    assert event.schema_version == "1.2"
    assert event.host == "host-a"
    assert event.ts == audit_ts_to_iso(1766000000.123)
    assert event.ts.endswith("Z") and len(event.ts) == 24

    info = event.process
    assert info is not None
    assert (info.pid, info.ppid, info.uid, info.user) == (5678, 1234, 1000, "alice")
    assert info.exe == "/usr/bin/ls"
    assert info.cmdline == "ls -la"
    assert info.parent_exe == "/usr/bin/bash"
    assert info.parent_cmdline == "bash -l"
    assert info.start_time == 1700000000.5
    assert info.start_time_approx is False


def test_build_event_dead_process_falls_back_to_audit_timestamp() -> None:
    event = build_exec_event(records("simple_exec.log"), start_time=None)

    assert event is not None and event.process is not None
    assert event.process.start_time == 1766000000.123
    assert event.process.start_time_approx is True


def test_failed_exec_and_other_key_are_ignored() -> None:
    failed = records("failed_exec.log")
    other = records("other_key.log")

    assert classify_group(failed) == "failed_exec"
    assert build_exec_event(failed) is None
    assert classify_group(other) == "other_key"
    assert build_exec_event(other) is None


def test_incomplete_group_is_ignored() -> None:
    syscall_only = records("simple_exec.log")[:1]

    assert classify_group(syscall_only) == "incomplete"
    assert build_exec_event(syscall_only) is None


def test_audit_timestamp_conversion_is_exact_to_the_millisecond() -> None:
    assert audit_ts_to_iso(0.0) == "1970-01-01T00:00:00.000Z"
    assert audit_ts_to_iso(1700000000.123) == "2023-11-14T22:13:20.123Z"
    assert audit_ts_to_iso(1766000000.001) == "2025-12-17T19:33:20.001Z"
