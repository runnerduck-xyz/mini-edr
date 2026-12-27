"""Startup inventory (preexisting=true snapshot) in auditd mode."""

from __future__ import annotations

import os

from agent.schema import event_process_key
from agent.sensors.auditd_sensor import AuditdProcessSensor
from agent.sensors.process_sensor import build_startup_inventory


def test_startup_inventory_marks_preexisting_and_skips_kernel_threads() -> None:
    events = build_startup_inventory("host-a", ts="2026-12-14T15:00:00.000Z")
    assert events
    assert all(e.process is not None and e.process.preexisting for e in events)
    assert all(e.source == "psutil" for e in events)
    assert all(e.process.exe for e in events)
    assert all(e.process.ppid != 2 for e in events)
    # Own python process must be in the snapshot.
    assert any(e.process.pid == os.getpid() for e in events)
    assert len({event_process_key(e) for e in events}) == len(events)


def test_auditd_sensor_emits_inventory_only_once(tmp_path) -> None:
    log = tmp_path / "audit.log"
    log.write_text("")
    sensor = AuditdProcessSensor("host-a", log, from_start=True, emit_inventory=True)
    first = sensor.poll()
    second = sensor.poll()
    assert first and all(e.process.preexisting for e in first)
    assert not any(e.process and e.process.preexisting for e in second)
