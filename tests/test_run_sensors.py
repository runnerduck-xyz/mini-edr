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
    assert all(item["schema_version"] == "1.2" for item in parsed)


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


def test_send_mode_sends_heartbeat_with_stats(monkeypatch: pytest.MonkeyPatch) -> None:
    from agent import heartbeat as heartbeat_module
    from agent import run_sensors

    class StatsSensor(FakeSensor):
        def stats(self) -> dict[str, int]:
            return {"events": 1}

    class FakeSender:
        def __init__(self, **kwargs: object) -> None:
            self.backend_url = "http://backend"
            self.events_sent = 0
            self.events_spooled = 0
            self.events_rejected = 0
            self.closed = False

        def add(self, event: Event) -> None:
            self.events_sent += 1

        def tick(self) -> None:
            pass

        def close(self) -> None:
            self.closed = True

    beats: list[dict[str, object]] = []

    class FakeHeartbeat:
        def __init__(self, backend_url: str, host: str) -> None:
            self.closed = False

        def send(self, **kwargs: object) -> dict[str, object]:
            beats.append(kwargs)
            return {"ok": True}

        def close(self) -> None:
            self.closed = True

    monkeypatch.setattr(run_sensors, "build_sensors", lambda *_args, **_kw: [StatsSensor("test-host")])
    monkeypatch.setattr(run_sensors, "Sender", FakeSender)
    monkeypatch.setattr(heartbeat_module, "HeartbeatSender", FakeHeartbeat)

    code = run_sensors.main(["--send", "--heartbeat", "--duration", "0.12", "--interval", "0.04"])

    assert code == 0
    assert len(beats) >= 1
    assert {"event_rate", "spool_size", "sensor_stats"} <= set(beats[0])
    assert beats[0]["sensor_stats"] == {"StatsSensor": {"events": 1}}
