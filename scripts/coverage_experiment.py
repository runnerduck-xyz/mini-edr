#!/usr/bin/env python3
"""Coverage experiment: psutil polling vs auditd for a 150-command workload.

Run as root so the audit log is readable:
    sudo -E "$(command -v python)" scripts/coverage_experiment.py

It runs ProcessSensor at 2.0 s and 0.5 s poll intervals AND AuditdProcessSensor at
the same time, launches 150 commands (each with a unique marker argument, a mix of
short-lived and long-lived), and writes:
    data/m3_coverage/psutil_2s.jsonl
    data/m3_coverage/psutil_0.5s.jsonl
    data/m3_coverage/auditd.jsonl
    data/m3_coverage/workload.json
The M3 notebook reads those files and computes marker coverage per sensor and
duration class. No Jupyter needed here.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent.config import load_config
from agent.sensors.auditd_sensor import AuditdProcessSensor
from agent.sensors.process_sensor import ProcessSensor

OUT_DIR = REPO_ROOT / "data" / "m3_coverage"
TOTAL_COMMANDS = 150
LAUNCH_INTERVAL = 0.05
AUDITD_POLL_INTERVAL = 0.10
PSUTIL_FAST_INTERVAL = 0.50
PSUTIL_SLOW_INTERVAL = 2.00
TAIL_SECONDS = 0.80  # lets the 300 ms audit group timeout flush the last event
SENSOR_NAMES = ("psutil_2s", "psutil_0.5s", "auditd")

TRUE = shutil.which("true") or "/bin/true"
LS = shutil.which("ls") or "/bin/ls"
UNAME = shutil.which("uname") or "/usr/bin/uname"
BASH = shutil.which("bash") or "/bin/bash"
SLEEP_LONG = 3.0
SLEEP_SHORT = 0.05


def build_workload() -> list[dict[str, Any]]:
    """150 commands with unique markers: ~20% long-lived (3 s), ~80% short-lived."""
    commands: list[dict[str, Any]] = []
    for i in range(TOTAL_COMMANDS):
        marker = f"m_{i}"
        if i % 5 == 0:
            argv = [BASH, "-c", f"sleep {SLEEP_LONG:g}; : {marker}"]
            duration_class = "long"
        else:
            variant = i % 4
            if variant == 0:
                argv = [TRUE, marker]
            elif variant == 1:
                argv = [LS, f"/nonexistent_{marker}"]
            elif variant == 2:
                argv = [UNAME, "-a", marker]
            else:
                argv = [BASH, "-c", f"sleep {SLEEP_SHORT:g}; : {marker}"]
            duration_class = "short"
        commands.append({"marker": marker, "command": argv, "duration_class": duration_class})
    return commands


def write_workload(commands: list[dict[str, Any]], host: str, started: str) -> None:
    payload = {
        "host": host,
        "started_at": started,
        "duration_classes": {"short": "< 0.5 s", "long": ">= 0.5 s"},
        "commands": {
            item["marker"]: {
                "command": item["command"],
                "duration_class": item["duration_class"],
            }
            for item in commands
        },
    }
    (OUT_DIR / "workload.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def write_events(name: str, events: list[Any]) -> None:
    path = OUT_DIR / f"{name}.jsonl"
    with path.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(event.model_dump_json() + "\n")


def marker_in_cmdline(marker: str, cmdline: str | None) -> bool:
    """True if `marker` appears as its own token (m_1 must not match m_10).

    Markers can be plain arguments (true m_1) or part of a path (/nonexistent_m_1),
    so we only guard against a digit right before/after the marker.
    """
    if not cmdline:
        return False
    return re.search(rf"(?<!\d){re.escape(marker)}(?!\d)", cmdline) is not None


def compute_coverage(
    out_dir: Path | str = OUT_DIR,
    sensor_names: tuple[str, ...] = SENSOR_NAMES,
) -> dict[str, Any] | None:
    """Read workload.json + <sensor>.jsonl and return coverage rows (None if missing).

    Used by the M3 notebook so the metric lives in one place, not copied in a cell.
    """
    out_path = Path(out_dir)
    workload_path = out_path / "workload.json"
    if not workload_path.exists():
        return None
    workload = json.loads(workload_path.read_text(encoding="utf-8"))
    commands: dict[str, Any] = workload["commands"]
    classes = ("short", "long")
    totals = {
        cls: sum(1 for item in commands.values() if item["duration_class"] == cls)
        for cls in classes
    }

    rows: list[dict[str, Any]] = []
    for sensor in sensor_names:
        path = out_path / f"{sensor}.jsonl"
        detected: set[str] = set()
        event_count = 0
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                event = json.loads(line)
                event_count += 1
                cmdline = (event.get("process") or {}).get("cmdline")
                for marker in commands:
                    if marker not in detected and marker_in_cmdline(marker, cmdline):
                        detected.add(marker)

        row: dict[str, Any] = {"sensor": sensor, "events": event_count}
        for cls in classes:
            hit = sum(1 for marker in detected if commands[marker]["duration_class"] == cls)
            row[f"{cls} detected"] = hit
            row[f"{cls} total"] = totals[cls]
            row[f"{cls} coverage"] = hit / totals[cls] if totals[cls] else 0.0
        row["overall coverage"] = len(detected) / len(commands) if commands else 0.0
        rows.append(row)

    return {"workload": workload, "rows": rows}


def run_experiment() -> int:
    config = load_config()
    host = str(config["host"])
    audit_log_path = str(config["audit_log_path"])

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    commands = build_workload()
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    write_workload(commands, host, started_at)

    psutil_slow = ProcessSensor(host)
    psutil_fast = ProcessSensor(host)
    auditd = AuditdProcessSensor(host, log_path=audit_log_path)

    # Baselines: psutil ingests the current process table, auditd seeks to EOF.
    psutil_slow.poll()
    psutil_fast.poll()
    auditd.poll()

    events: dict[str, list[Any]] = {"psutil_2s": [], "psutil_0.5s": [], "auditd": []}
    start = time.monotonic()
    next_launch = start
    next_slow = start + PSUTIL_SLOW_INTERVAL
    next_fast = start + PSUTIL_FAST_INTERVAL
    next_auditd = start + AUDITD_POLL_INTERVAL

    next_index = 0
    tail_until: float | None = None
    children: list[subprocess.Popen[bytes]] = []
    hard_deadline = start + 60.0  # safety bound: never hang if a workload process hangs

    while time.monotonic() < hard_deadline:
        now = time.monotonic()

        # Reap finished processes so they do not linger as zombies.
        for child in list(children):
            if child.poll() is not None:
                children.remove(child)

        if next_index < len(commands) and now >= next_launch:
            spec = commands[next_index]
            children.append(
                subprocess.Popen(
                    spec["command"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                )
            )
            next_index += 1
            next_launch += LAUNCH_INTERVAL
            if next_index == len(commands):
                tail_until = now + SLEEP_LONG + TAIL_SECONDS

        if now >= next_slow:
            events["psutil_2s"].extend(psutil_slow.poll())
            next_slow += PSUTIL_SLOW_INTERVAL
        if now >= next_fast:
            events["psutil_0.5s"].extend(psutil_fast.poll())
            next_fast += PSUTIL_FAST_INTERVAL
        if now >= next_auditd:
            events["auditd"].extend(auditd.poll())
            next_auditd += AUDITD_POLL_INTERVAL

        done_launching = next_index == len(commands)
        if done_launching and not children and tail_until is not None and now >= tail_until:
            break

        time.sleep(0.01)

    # One last poll of every sensor to drain anything already in the log.
    events["psutil_2s"].extend(psutil_slow.poll())
    events["psutil_0.5s"].extend(psutil_fast.poll())
    events["auditd"].extend(auditd.poll())

    # Cleanup if the safety deadline was hit.
    for child in children:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()

    write_events("psutil_2s", events["psutil_2s"])
    write_events("psutil_0.5s", events["psutil_0.5s"])
    write_events("auditd", events["auditd"])

    elapsed = time.monotonic() - start
    print(f"workload: {len(commands)} commands in {elapsed:.1f}s ({host})")
    for name, sensor_events in events.items():
        kinds: dict[str, int] = {}
        for event in sensor_events:
            kinds[event.type] = kinds.get(event.type, 0) + 1
        print(f"  {name:11s}: {len(sensor_events)} events {kinds}")
    print(f"  auditd stats: {auditd.stats()}")
    print(f"output: {OUT_DIR}")
    print("Now open notebooks/M3_auditd.ipynb (or read workload.json + *.jsonl).")
    return 0


def main() -> int:
    try:
        return run_experiment()
    except PermissionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
