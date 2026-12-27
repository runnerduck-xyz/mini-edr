"""The runner loop: bounded duration, one poll per sensor per tick."""

from __future__ import annotations

import json
import time

import pytest

from agent.run_sensors import build_sensors, collect, iter_events, print_sensor_stats
from agent.schema import Event, new_event
from agent.sensors.auditd_sensor import AuditdProcessSensor
from agent.sensors.base import Sensor
from agent.sensors.net_sensor import NetSensor
from agent.sensors.process_sensor import ProcessSensor


class FakeSensor(Sensor):
    """Minimal sensor: one event per poll, no OS involved."""

    def poll(self) -> list[Event]:
        return [
            new_event(
                self.host,
                "process_exec",
                process={"pid": 1, "ppid": 0, "start_time": 1.0, "exe": "/bin/fake"},
            )
        ]


def test_iter_events_stops_after_duration() -> None:
    sensor = FakeSensor("test-host")
    started = time.monotonic()

    events = list(iter_events([sensor], interval=0.05, duration=0.2))

    assert time.monotonic() - started < 2.0  # bounded: no infinite collection
    assert len(events) >= 2  # several polls happened
    assert all(event.type == "process_exec" for event in events)


def test_collect_prints_one_json_line_per_event(capsys) -> None:
    count = collect([FakeSensor("test-host")], interval=0.05, duration=0.12)

    lines = [line for line in capsys.readouterr().out.splitlines() if line]
    assert count == len(lines)
    assert count >= 1
    parsed = [json.loads(line) for line in lines]
    assert all(item["schema_version"] == "1.1" for item in parsed)


def test_build_sensors_selects_process_source() -> None:
    default = build_sensors("test-host")
    assert isinstance(default[0], ProcessSensor)
    assert isinstance(default[1], NetSensor)

    auditd = build_sensors("test-host", "auditd", "/tmp/audit.log")
    assert isinstance(auditd[0], AuditdProcessSensor)
    assert isinstance(auditd[1], NetSensor)

    with pytest.raises(ValueError, match="process_source must be one of"):
        build_sensors("test-host", "ebpf")


def test_print_sensor_stats_only_prints_sensors_with_stats(capsys) -> None:
    class StatsSensor(FakeSensor):
        def stats(self) -> dict[str, int]:
            return {"parse_errors": 3, "skipped_failed_exec": 1, "skipped_other_key": 2}

    print_sensor_stats([FakeSensor("test-host"), StatsSensor("test-host")])

    err = capsys.readouterr().err
    assert "StatsSensor" in err
    assert "'parse_errors': 3" in err
    assert "FakeSensor" not in err
