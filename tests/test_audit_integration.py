"""Integration test with real auditd rules. Skipped unless root + rules installed."""

from __future__ import annotations

import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from agent.config import load_config
from agent.sensors.auditd_sensor import AuditdProcessSensor


def _audit_rules_installed() -> bool:
    if sys.platform != "linux" or os.geteuid() != 0:
        return False
    try:
        result = subprocess.run(
            ["auditctl", "-l"], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if result.returncode != 0:
        return False
    output = result.stdout
    return "edr_exec" in output and "execve" in output


pytestmark = [
    pytest.mark.audit,
    pytest.mark.skipif(
        not _audit_rules_installed(),
        reason="requires root and auditd rules installed (scripts/audit/install_rules.sh)",
    ),
]


def test_live_execve_event_arrives_from_audit_log() -> None:
    config = load_config()
    log_path = Path(str(config["audit_log_path"]))
    if not log_path.exists():
        pytest.skip(f"audit log not found: {log_path}")

    sensor = AuditdProcessSensor(str(config["host"]), log_path, from_start=False)
    sensor.poll()  # open the log and seek to the end before running the command

    marker = f"marker_{uuid.uuid4().hex[:8]}"
    subprocess.run(["/bin/true", marker], check=True, timeout=5)

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        for event in sensor.poll():
            info = event.process
            if info is not None and info.cmdline and marker in info.cmdline.split():
                assert event.type == "process_exec"
                assert event.source == "auditd"
                assert info.exe in {"/bin/true", "/usr/bin/true"}
                return
        time.sleep(0.1)

    pytest.fail(f"no auditd process_exec event with marker {marker} within 5 s")
