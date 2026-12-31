"""AuditdProcessSensor tests: tailing, rotation, partial lines, errors, stats."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import psutil
import pytest

from agent.sensors import auditd_sensor
from agent.sensors.audit_parser import audit_ts_to_iso
from agent.sensors.auditd_sensor import AuditdProcessSensor, uid_to_username

FIXTURES = Path(__file__).parent / "fixtures" / "audit"


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def copy_fixture(tmp_path: Path, name: str) -> Path:
    dest = tmp_path / "audit.log"
    shutil.copyfile(FIXTURES / name, dest)
    return dest


def drain(sensor: AuditdProcessSensor, clock: FakeClock) -> list:
    """First poll reads lines; advancing past the group timeout flushes the last group."""
    events = sensor.poll()
    clock.advance(0.31)
    events.extend(sensor.poll())
    return events


def event_lines(
    ts: float,
    serial: int,
    pid: int,
    *,
    ppid: int = 1,
    uid: int = 1000,
    exe: str = "/bin/true",
    arg: str = "true",
    eoe: bool = True,
) -> list[str]:
    header = f"msg=audit({ts:.3f}:{serial})"
    lines = [
        f"type=SYSCALL {header}: arch=c000003e syscall=59 success=yes exit=0 "
        f"a0=0 a1=0 a2=0 a3=0 items=2 ppid={ppid} pid={pid} auid={uid} uid={uid} "
        f'gid={uid} euid={uid} comm="true" exe="{exe}" subj=unconfined key="edr_exec"',
        f'type=EXECVE {header}: argc=1 a0="{arg}"',
    ]
    if eoe:
        lines.append(f"type=EOE {header}:")
    return lines


def test_reads_fixture_from_start_and_builds_auditd_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = copy_fixture(tmp_path, "simple_exec.log")
    clock = FakeClock()
    monkeypatch.setattr(auditd_sensor, "read_start_time", lambda pid: 1700000000.5)
    monkeypatch.setattr(auditd_sensor, "read_proc_exe", lambda pid: "/usr/bin/bash")
    monkeypatch.setattr(auditd_sensor, "read_proc_cmdline", lambda pid: "bash -l")

    sensor = AuditdProcessSensor("host-a", path, from_start=True, clock=clock)
    events = drain(sensor, clock)

    assert len(events) == 1
    event = events[0]
    assert event.type == "process_exec"
    assert event.source == "auditd"
    assert event.host == "host-a"
    assert event.ts == audit_ts_to_iso(1766000000.123)
    info = event.process
    assert info is not None
    assert (info.pid, info.ppid, info.uid) == (5678, 1234, 1000)
    assert info.user == uid_to_username(1000)
    assert info.exe == "/usr/bin/ls"
    assert info.cmdline == "ls -la"
    assert info.parent_exe == "/usr/bin/bash"
    assert info.parent_cmdline == "bash -l"
    assert info.start_time == 1700000000.5
    assert info.start_time_approx is False
    assert sensor.stats() == {"parse_errors": 0, "skipped_failed_exec": 0, "skipped_other_key": 0}


def test_dead_process_falls_back_to_audit_timestamp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = copy_fixture(tmp_path, "simple_exec.log")
    clock = FakeClock()
    # /proc/<pid> lookup returns None: the process already exited before we parsed it.
    monkeypatch.setattr(auditd_sensor, "read_start_time", lambda pid: None)
    monkeypatch.setattr(auditd_sensor, "read_proc_exe", lambda pid: None)
    monkeypatch.setattr(auditd_sensor, "read_proc_cmdline", lambda pid: None)

    sensor = AuditdProcessSensor("host-a", path, from_start=True, clock=clock)
    events = drain(sensor, clock)

    assert len(events) == 1
    info = events[0].process
    assert info is not None
    assert info.start_time == 1766000000.123
    assert info.start_time_approx is True
    assert info.parent_exe is None and info.parent_cmdline is None


@pytest.mark.skipif(sys.platform != "linux", reason="needs Linux /proc and the sleep binary")
def test_live_process_start_time_matches_psutil_and_reads_proc_parent(tmp_path: Path) -> None:
    proc = subprocess.Popen(["sleep", "5"])
    try:
        path = tmp_path / "audit.log"
        lines = event_lines(
            1766000100.250,
            5000,
            proc.pid,
            ppid=os.getpid(),
            uid=os.getuid(),
            exe="/usr/bin/sleep",
            arg="sleep 5",
        )
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        clock = FakeClock()
        sensor = AuditdProcessSensor("host-a", path, from_start=True, clock=clock)

        events = sensor.poll()
        assert len(events) == 1
        info = events[0].process
        assert info is not None
        assert info.start_time_approx is False
        assert info.start_time == round(psutil.Process(proc.pid).create_time(), 3)
        assert info.parent_exe is not None and info.parent_exe.startswith("/")
        assert info.parent_cmdline is not None and "pytest" in info.parent_cmdline
        assert info.user == uid_to_username(os.getuid())
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_starts_at_end_by_default(tmp_path: Path) -> None:
    path = copy_fixture(tmp_path, "simple_exec.log")
    clock = FakeClock()
    sensor = AuditdProcessSensor("host-a", path, from_start=False, clock=clock)

    assert sensor.poll() == []  # existing log content ignored

    with path.open("a", encoding="utf-8") as handle:
        handle.write("\n".join(event_lines(1766000200.000, 6000, 6001, arg="true")) + "\n")

    events = sensor.poll()
    assert [event.process.pid for event in events if event.process] == [6001]


def test_partial_line_at_eof_waits_for_newline(tmp_path: Path) -> None:
    path = tmp_path / "audit.log"
    lines = event_lines(1766000300.000, 7000, 7001, arg="true")
    # Last line (EOE) has no trailing newline yet (partial write).
    path.write_text("\n".join(lines[:-1]) + "\n" + lines[-1], encoding="utf-8")
    clock = FakeClock()
    sensor = AuditdProcessSensor("host-a", path, from_start=True, clock=clock)

    assert sensor.poll() == []  # EOE not read yet, group still open

    with path.open("a", encoding="utf-8") as handle:
        handle.write("\n")
    events = sensor.poll()

    assert len(events) == 1
    assert events[0].process is not None and events[0].process.pid == 7001


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="Windows cannot rename audit.log while the sensor keeps it open",
)
def test_rotation_finishes_old_file_then_reads_new_one_from_start(tmp_path: Path) -> None:
    path = tmp_path / "audit.log"
    path.write_text("\n".join(event_lines(1766000400.000, 8000, 8001)) + "\n", encoding="utf-8")
    clock = FakeClock()
    sensor = AuditdProcessSensor("host-a", path, from_start=True, clock=clock)
    assert [event.process.pid for event in sensor.poll() if event.process] == [8001]

    rotated = tmp_path / "audit.log.1"
    path.rename(rotated)
    # Data written to the old inode before auditd reopens it is still read.
    with rotated.open("a", encoding="utf-8") as handle:
        handle.write("\n".join(event_lines(1766000401.000, 8001, 8002)) + "\n")
    path.write_text("\n".join(event_lines(1766000402.000, 8002, 8003)) + "\n", encoding="utf-8")

    events = sensor.poll()
    assert [event.process.pid for event in events if event.process] == [8002, 8003]


def test_truncated_log_restarts_from_the_beginning(tmp_path: Path) -> None:
    path = tmp_path / "audit.log"
    path.write_text("\n".join(event_lines(1766000500.000, 9000, 9001)) + "\n", encoding="utf-8")
    clock = FakeClock()
    sensor = AuditdProcessSensor("host-a", path, from_start=True, clock=clock)
    assert [event.process.pid for event in sensor.poll() if event.process] == [9001]

    # copytruncate style rotation: same inode, smaller file starting from offset 0.
    path.write_text(
        "\n".join(event_lines(1766000501.000, 9001, 9002, arg="x")) + "\n", encoding="utf-8"
    )
    events = sensor.poll()

    assert [event.process.pid for event in events if event.process] == [9002]


@pytest.mark.skipif(
    sys.platform != "linux" or os.geteuid() == 0,
    reason="root can read chmod 000 files; chmod 000 is not enforced on Windows",
)
def test_unreadable_log_raises_clear_error_with_sudo_hint(tmp_path: Path) -> None:
    path = tmp_path / "audit.log"
    path.write_text("irrelevant\n", encoding="utf-8")
    path.chmod(0o000)
    sensor = AuditdProcessSensor("host-a", path, from_start=True, clock=FakeClock())
    try:
        with pytest.raises(PermissionError, match="sudo -E"):
            sensor.poll()
    finally:
        path.chmod(0o644)


def test_malformed_lines_never_crash_and_are_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "audit.log"
    content = (
        (FIXTURES / "simple_exec.log").read_text(encoding="utf-8")
        + (FIXTURES / "failed_exec.log").read_text(encoding="utf-8")
        + (FIXTURES / "other_key.log").read_text(encoding="utf-8")
        + "garbage line without an audit header\n"
        + 'type=EXECVE msg=audit(1766000099.000:9999): a0="unterminated\n'
    )
    path.write_text(content, encoding="utf-8")
    clock = FakeClock()
    monkeypatch.setattr(auditd_sensor, "read_start_time", lambda pid: None)
    monkeypatch.setattr(auditd_sensor, "read_proc_exe", lambda pid: None)
    monkeypatch.setattr(auditd_sensor, "read_proc_cmdline", lambda pid: None)

    sensor = AuditdProcessSensor("host-a", path, from_start=True, clock=clock)
    events = drain(sensor, clock)

    assert len(events) == 1
    assert events[0].process is not None and events[0].process.pid == 5678
    stats = sensor.stats()
    assert stats["parse_errors"] == 2  # garbage line + unterminated quote
    assert stats["skipped_failed_exec"] == 1
    assert stats["skipped_other_key"] == 1


def test_hex_and_split_fixtures_build_cmdlines(tmp_path: Path) -> None:
    path = copy_fixture(tmp_path, "hex_encoded.log")
    clock = FakeClock()
    sensor = AuditdProcessSensor("host-a", path, from_start=True, clock=clock)
    events = drain(sensor, clock)

    assert len(events) == 1
    info = events[0].process
    assert info is not None
    assert info.exe == "/bin/cat"
    assert info.cmdline == "cat hello world /etc/passwd"

    path = copy_fixture(tmp_path, "long_split.log")
    clock = FakeClock()
    sensor = AuditdProcessSensor("host-a", path, from_start=True, clock=clock)
    events = drain(sensor, clock)

    assert len(events) == 1
    info = events[0].process
    assert info is not None
    assert info.cmdline is not None and info.cmdline.startswith("bash long_aaaa")
    assert info.cmdline.endswith("bbbb")
    assert len(info.cmdline) == len("bash ") + 306


def test_two_interleaved_serials_both_produce_events(tmp_path: Path) -> None:
    path = copy_fixture(tmp_path, "two_serials.log")
    clock = FakeClock()
    sensor = AuditdProcessSensor("host-a", path, from_start=True, clock=clock)
    events = drain(sensor, clock)

    assert sorted(event.process.pid for event in events if event.process) == [4001, 4002]
    assert sensor.stats()["parse_errors"] == 0


def test_close_releases_log_handle_and_context_manager_closes(tmp_path: Path) -> None:
    path = copy_fixture(tmp_path, "simple_exec.log")
    sensor = AuditdProcessSensor("host-a", path, from_start=True, clock=FakeClock())
    sensor.poll()
    handle = sensor._file
    assert handle is not None and not handle.closed
    sensor.close()
    assert handle.closed
    assert sensor._file is None
    sensor.close()  # idempotent

    with AuditdProcessSensor("host-a", path, from_start=True, clock=FakeClock()) as ctx:
        ctx.poll()
        inner = ctx._file
        assert inner is not None and not inner.closed
    assert inner.closed
    assert ctx._file is None
