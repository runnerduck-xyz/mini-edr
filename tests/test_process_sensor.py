"""ProcessSensor tests: silent baseline, then one event per new process."""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from agent.schema import Event, make_process_key
from agent.sensors.process_sensor import ProcessSensor

HOST = "test-host"
TIMEOUT = 5.0


def wait_for_pid(sensor: ProcessSensor, pid: int, timeout: float = TIMEOUT) -> Event | None:
    """Poll until an event for `pid` shows up (process startup is not instant)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for event in sensor.poll():
            if event.process is not None and event.process.pid == pid:
                return event
        time.sleep(0.05)
    return None


def test_first_poll_is_a_silent_baseline() -> None:
    sensor = ProcessSensor(HOST)

    assert sensor.poll() == []


def test_detects_newly_spawned_sleep() -> None:
    if sys.platform == "win32":
        pytest.skip("level-01 test uses the Unix sleep binary")

    sensor = ProcessSensor(HOST)
    sensor.poll()  # baseline: everything already running is ignored

    proc = subprocess.Popen(["sleep", "5"])
    try:
        event = wait_for_pid(sensor, proc.pid)
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    assert event is not None, "spawned process was not reported"
    assert event.type == "process_exec"
    assert event.host == HOST
    assert event.source == "psutil"

    info = event.process
    assert info is not None
    assert info.pid == proc.pid
    assert info.ppid == os.getpid()
    assert info.exe is not None and info.exe.endswith("sleep")
    assert info.cmdline == "sleep 5"
    assert isinstance(info.uid, int)
    assert info.user is not None
    # Parent information is what enrichment (M4) will build on.
    assert info.parent_exe is not None and info.parent_exe.startswith("/")
    assert info.parent_cmdline is not None and "pytest" in info.parent_cmdline
    assert make_process_key(HOST, info.pid, info.start_time).startswith(f"{HOST}:{info.pid}:")


def test_same_process_is_reported_only_once() -> None:
    if sys.platform == "win32":
        pytest.skip("level-01 test uses the Unix sleep binary")

    sensor = ProcessSensor(HOST)
    sensor.poll()

    proc = subprocess.Popen(["sleep", "5"])
    try:
        assert wait_for_pid(sensor, proc.pid) is not None
        assert wait_for_pid(sensor, proc.pid, timeout=0.3) is None
    finally:
        proc.terminate()
        proc.wait(timeout=5)
