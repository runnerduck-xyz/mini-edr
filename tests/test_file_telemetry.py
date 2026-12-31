"""S5 file telemetry tests: audit parser/sensor file_change + rule generation."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from agent.config import DEFAULT_FILE_WATCH, load_config
from agent.sensors.audit_parser import (
    audit_ts_to_iso,
    build_file_events,
    classify_file_group,
    group_records,
    parse_line,
)
from agent.sensors.auditd_sensor import AuditdProcessSensor
from scripts.audit.generate_file_rules import expand_watch_paths, generate, render_rules

FIXTURES = Path(__file__).parent / "fixtures" / "audit"


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def group_for(name: str) -> list[dict]:
    records = [parse_line(line) for line in (FIXTURES / name).read_text().splitlines() if line.strip()]
    groups = group_records(records, clock=lambda: 0.0)
    assert len(groups) == 1
    return groups[0]


def test_modify_create_delete_rename_ops() -> None:
    cases = {
        "file_modify.log": [("modify", "/etc/passwd")],
        "file_create.log": [("create", "/tmp/edr_sandbox/new.sh")],
        "file_delete.log": [("delete", "/tmp/edr_sandbox/old.sh")],
        "file_rename.log": [("rename", "/tmp/edr_sandbox/b.sh")],
    }
    for name, expected in cases.items():
        group = group_for(name)
        assert classify_file_group(group) == "ok"
        events = build_file_events(group, "host-a")
        assert len(events) == len(expected)
        for event, (op, path) in zip(events, expected):
            assert event.type == "file_change"
            assert event.source == "auditd"
            assert event.file is not None
            assert (event.file.op, event.file.path) == (op, path)
            assert event.file.pid in (4321, 4322, 4323, 4324)
            assert event.ts == audit_ts_to_iso(
                parse_line((FIXTURES / name).read_text().splitlines()[0])["ts"]
            )


def test_failed_file_and_hex_path() -> None:
    failed = group_for("file_failed.log")
    assert classify_file_group(failed) == "failed_file"
    assert build_file_events(failed) == []

    events = build_file_events(group_for("file_hex_name.log"), "host-a")
    assert len(events) == 1 and events[0].file.path == "/tmp/edr_sandbox/hello world"
    assert events[0].file.op == "create"


def test_sensor_emits_file_events_and_keeps_exec(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    content = "\n".join(
        (FIXTURES / name).read_text().strip()
        for name in ("simple_exec.log", "file_modify.log", "file_create.log", "file_failed.log")
    )
    log.write_text(content + "\n")
    clock = FakeClock()
    sensor = AuditdProcessSensor("host-a", log, from_start=True, clock=clock)
    events = sensor.poll()
    clock.advance(0.31)
    events.extend(sensor.poll())

    assert [e.type for e in events] == ["process_exec", "file_change", "file_change"]
    file_events = [e for e in events if e.type == "file_change"]
    assert {(e.file.pid, e.file.op) for e in file_events} == {(4321, "modify"), (4322, "create")}
    assert all(e.source == "auditd" for e in events)
    stats = sensor.stats()
    assert stats["parse_errors"] == 0


def test_config_file_watch_defaults(tmp_path: Path) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(
        "host: test-host\nbackend_url: http://127.0.0.1:8000\npoll_interval: 1\n"
        "dry_run: true\nbatch_size: 10\nflush_interval: 1\ndb_path: x.db\nspool_dir: spool\n"
    )
    loaded = load_config(config)
    assert loaded["file_watch"] == DEFAULT_FILE_WATCH


def test_generate_rules_expands_existing_globs_and_keeps_literals(tmp_path: Path) -> None:
    home = tmp_path / "users" / "alice"
    ssh = home / ".ssh"
    ssh.mkdir(parents=True)
    literal = tmp_path / "watched.txt"
    literal.write_text("x")
    missing_glob = str(tmp_path / "nobody" / "*" / ".ssh")
    paths = expand_watch_paths([str(literal), str(tmp_path / "users" / "*" / ".ssh"), missing_glob])
    assert paths == [str(literal), str(ssh)]

    config = tmp_path / "config.yaml"
    config.write_text(
        "host: test-host\nbackend_url: http://127.0.0.1:8000\npoll_interval: 1\n"
        "dry_run: true\nbatch_size: 10\nflush_interval: 1\ndb_path: x.db\nspool_dir: spool\n"
        f"file_watch:\n  - {literal}\n  - {tmp_path}/users/*/.ssh\n"
    )
    out = tmp_path / "98-edr-files.rules"
    generate(config, out)
    text = out.read_text()
    assert f"-w {literal} -p wa -k edr_file" in text
    assert f"-w {ssh} -p wa -k edr_file" in text
    assert "edr_file" in render_rules([str(literal)])
    assert "PARENT" not in text


def test_install_and_remove_scripts_require_root_and_reference_both_rule_files() -> None:
    repo = Path(__file__).parent.parent
    for script in ("install_rules.sh", "remove_rules.sh"):
        text = (repo / "scripts" / "audit" / script).read_text()
        assert "99-edr.rules" in text and "98-edr-files.rules" in text
        assert "id -u" in text
        # Running the bash scripts is a POSIX-only check (they call id -u).
        if sys.platform != "win32" and os.geteuid() != 0 and shutil.which("bash"):
            result = subprocess.run(
                ["bash", str(repo / "scripts" / "audit" / script)],
                capture_output=True, text=True,
            )
            assert result.returncode == 1
            assert "must be run as root" in result.stderr


def test_file_rules_file_exists_and_has_file_key() -> None:
    rules = Path(__file__).parent.parent / "scripts" / "audit" / "98-edr-files.rules"
    text = rules.read_text()
    assert "-w /etc/passwd -p wa -k edr_file" in text
    assert "-w /tmp/edr_sandbox -p wa -k edr_file" in text
