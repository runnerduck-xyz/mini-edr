"""Run the sensors, printing JSONL (default) or sending events to the backend (--send).

Usage:
    python -m agent.run_sensors                       # 20 s, JSONL to stdout
    python -m agent.run_sensors --duration 60
    python -m agent.run_sensors --send --duration 30  # batches to {backend_url}/ingest
    python -m agent.run_sensors --process-source auditd --duration 20
    python -m agent.run_sensors --config /path/to/config.yaml --interval 0.5

Diagnostics go to stderr, so `python -m agent.run_sensors | jq .` stays clean.
With --send, EDR_API_KEY must be set to the key the backend expects.
--process-source auditd reads the root-only audit log; run via
scripts/run_agent_root.sh (sudo -E preserves the venv and EDR_API_KEY).
"""

from __future__ import annotations

import argparse
import logging
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path

from agent.config import PROCESS_SOURCES, load_config
from agent.schema import Event
from agent.sender import Sender
from agent.sensors.auditd_sensor import DEFAULT_AUDIT_LOG, AuditdProcessSensor
from agent.sensors.base import Sensor
from agent.sensors.net_sensor import NetSensor
from agent.sensors.process_sensor import ProcessSensor

DEFAULT_DURATION_SECONDS = 20.0


def build_sensors(
    host: str,
    process_source: str = "psutil",
    audit_log_path: str | Path = DEFAULT_AUDIT_LOG,
) -> list[Sensor]:
    """Process source from --process-source/config plus the network sensor."""
    if process_source == "auditd":
        process_sensor: Sensor = AuditdProcessSensor(
            host, log_path=audit_log_path, emit_inventory=True
        )
    elif process_source == "psutil":
        process_sensor = ProcessSensor(host)
    else:
        raise ValueError(
            f"process_source must be one of {', '.join(PROCESS_SOURCES)}, got {process_source!r}"
        )
    return [process_sensor, NetSensor(host)]


def close_sensors(sensors: list[Sensor]) -> None:
    """Close any sensor holding OS resources (AuditdProcessSensor log handle)."""
    for sensor in sensors:
        close = getattr(sensor, "close", None)
        if callable(close):
            close()


def print_sensor_stats(sensors: list[Sensor]) -> None:
    """Print counters of sensors that expose stats() (AuditdProcessSensor)."""
    for sensor in sensors:
        stats_method = getattr(sensor, "stats", None)
        if callable(stats_method):
            print(f"stats {type(sensor).__name__}: {stats_method()}", file=sys.stderr)


def iter_events(
    sensors: list[Sensor],
    interval: float,
    duration: float,
    on_tick: Callable[[], None] | None = None,
) -> Iterator[Event]:
    """Yield events until the time limit, polling every `interval` seconds.

    duration <= 0 means "until interrupted". `on_tick` runs once per poll round, which
    lets the sender flush on time even when no new events arrive.
    """
    deadline = None if duration <= 0 else time.monotonic() + duration

    while deadline is None or time.monotonic() < deadline:
        for sensor in sensors:
            yield from sensor.poll()

        if on_tick is not None:
            on_tick()

        remaining = interval if deadline is None else min(interval, deadline - time.monotonic())
        if remaining > 0:
            time.sleep(remaining)


def collect(sensors: list[Sensor], interval: float, duration: float) -> int:
    """Print every event as one JSON line. Returns the event count."""
    count = 0
    for event in iter_events(sensors, interval, duration):
        print(event.model_dump_json(), flush=True)
        count += 1
    return count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="mini-edr sensor runner (JSONL or --send)")
    parser.add_argument("--config", type=Path, default=None, help="path to config.yaml")
    parser.add_argument(
        "--duration",
        type=float,
        default=DEFAULT_DURATION_SECONDS,
        help=f"seconds to collect, 0 = forever (default {DEFAULT_DURATION_SECONDS:g})",
    )
    parser.add_argument("--interval", type=float, default=None, help="override poll_interval")
    parser.add_argument(
        "--process-source",
        choices=PROCESS_SOURCES,
        default=None,
        help="how process execs are detected: psutil (polling) or auditd (audit log)",
    )
    parser.add_argument(
        "--send",
        action="store_true",
        help="send events to the backend via Sender instead of printing JSONL",
    )
    parser.add_argument(
        "--heartbeat",
        action="store_true",
        help="with --send: also POST /heartbeat every heartbeat_interval",
    )
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    host = str(config["host"])
    interval = float(args.interval if args.interval is not None else config["poll_interval"])
    process_source = args.process_source or str(config["process_source"])
    audit_log_path = str(config["audit_log_path"])

    if interval <= 0:
        parser.error("poll interval must be greater than 0")

    sensors = build_sensors(host, process_source, audit_log_path)
    print(
        f"collecting for {args.duration:g}s every {interval:g}s from "
        f"{', '.join(type(s).__name__ for s in sensors)} "
        f"(process_source={process_source}; psutil first poll = baseline, "
        "auditd starts at end of log)",
        file=sys.stderr,
    )

    if not args.send:
        try:
            count = collect(sensors, interval, args.duration)
        except KeyboardInterrupt:
            print("interrupted", file=sys.stderr)
            print_sensor_stats(sensors)
            return 130
        except (PermissionError, FileNotFoundError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        finally:
            close_sensors(sensors)
        print(f"done: {count} events", file=sys.stderr)
        print_sensor_stats(sensors)
        return 0

    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # one line per request is too chatty
    try:
        sender = Sender(
            backend_url=str(config["backend_url"]),
            batch_size=int(config["batch_size"]),
            flush_interval=float(config["flush_interval"]),
            spool_dir=str(config["spool_dir"]),
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    heartbeat = None
    heartbeat_interval = float(config["heartbeat_interval"])
    events_since_hb = [0]
    last_hb = [time.monotonic()]
    if args.heartbeat:
        from agent.heartbeat import HeartbeatSender, sensor_stats_for, spool_size_bytes

        try:
            heartbeat = HeartbeatSender(str(config["backend_url"]), host)
        except ValueError as exc:
            sender.close()
            print(f"error: {exc}", file=sys.stderr)
            return 2

        def send_heartbeat() -> None:
            now = time.monotonic()
            elapsed = now - last_hb[0]
            rate = events_since_hb[0] / elapsed if elapsed > 0 else 0.0
            events_since_hb[0] = 0
            last_hb[0] = now
            try:
                heartbeat.send(
                    event_rate=rate,
                    spool_size=spool_size_bytes(config["spool_dir"]),
                    sensor_stats=sensor_stats_for(sensors),
                )
            except Exception as exc:  # heartbeat must never stop telemetry
                print(f"heartbeat failed: {exc}", file=sys.stderr)

        send_heartbeat()  # initial beat so a short run still shows up in System health

    def on_tick() -> None:
        sender.tick()
        if heartbeat is not None and time.monotonic() - last_hb[0] >= heartbeat_interval:
            send_heartbeat()

    print(f"sending to {sender.backend_url}/ingest", file=sys.stderr)
    try:
        for event in iter_events(sensors, interval, args.duration, on_tick=on_tick):
            sender.add(event)
            events_since_hb[0] += 1
    except KeyboardInterrupt:
        print("interrupted, flushing remaining events...", file=sys.stderr)
        sender.close()
        if heartbeat is not None:
            heartbeat.close()
        close_sensors(sensors)
        print(
            f"done: sent={sender.events_sent} spooled={sender.events_spooled} "
            f"rejected={sender.events_rejected}",
            file=sys.stderr,
        )
        print_sensor_stats(sensors)
        return 130
    except (PermissionError, FileNotFoundError) as exc:
        sender.close()
        if heartbeat is not None:
            heartbeat.close()
        close_sensors(sensors)
        print(f"error: {exc}", file=sys.stderr)
        print_sensor_stats(sensors)
        return 2

    close_sensors(sensors)
    sender.close()  # flushes the last partial batch
    if heartbeat is not None:
        heartbeat.close()
    print(
        f"done: sent={sender.events_sent} spooled={sender.events_spooled} "
        f"rejected={sender.events_rejected}",
        file=sys.stderr,
    )
    print_sensor_stats(sensors)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
