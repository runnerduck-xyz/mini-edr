"""Benign activity generator: profiles, safety, stop-file, start/end log."""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from scripts.benign_activity import (
    PROFILES,
    ActivitySettings,
    commands_for_profile,
    run_activity,
)


def test_all_profiles_have_expected_safe_commands(tmp_path: Path) -> None:
    joined: dict[str, str] = {}
    for profile in PROFILES:
        cmds = commands_for_profile(profile, tmp_path, random.Random(0))
        text = " ".join(" ".join(argv) for _, argv in cmds)
        joined[profile] = text
        # No destructive system-level commands.
        for token in ("rm ", "dd ", "mkfs", "shutdown", "reboot", "chmod", "kill "):
            assert token not in text
        assert all(isinstance(argv, list) and argv for _, argv in cmds)
    assert "ls" in joined["office-user"] and "ps" in joined["office-user"]
    assert "git" in joined["developer"] and "gcc" in joined["developer"] and "grep" in joined["developer"]
    assert "systemctl" in joined["admin"] and "journalctl" in joined["admin"] and "pip" in joined["admin"]
    assert "sudo -n true" in joined["admin"]


def test_run_activity_logs_start_and_end_and_respects_stop_file(tmp_path: Path) -> None:
    now = [0.0]
    stop_file = tmp_path / "stop"
    log_file = tmp_path / "runs.jsonl"
    ran: list[list[str]] = []

    def runner(argv, **kwargs):
        ran.append(argv)
        # prepare_sandbox runs `git init` first, so count from the third run on.
        if len(ran) >= 4:
            stop_file.write_text("stop")
        return None

    def sleeper(seconds: float) -> None:
        now[0] += seconds

    settings = ActivitySettings(
        profile="developer",
        duration=0,
        stop_file=stop_file,
        log_file=log_file,
        sandbox_dir=tmp_path / "sandbox",
        seed=1,
        dry_run=False,
        time_scale=0.01,
    )
    end = run_activity(settings, runner=runner, clock=lambda: now[0], wall_clock=lambda: 1000.0 + now[0], sleeper=sleeper)

    assert end["stop_reason"] == "stop_file"
    assert end["executed"] >= 3
    assert stop_file.exists()
    records = [json.loads(line) for line in log_file.read_text().splitlines()]
    assert [r["event"] for r in records] == ["start", "end"]
    assert records[0]["run_id"] == records[1]["run_id"]
    assert records[1]["executed"] == end["executed"]
    assert all(isinstance(argv, list) for argv in ran)


def test_run_activity_dry_run_does_not_call_runner(tmp_path: Path) -> None:
    now = [0.0]
    calls: list[object] = []
    printed: list[str] = []

    def runner(*args, **kwargs):
        calls.append(1)
        return None

    def sleeper(seconds: float) -> None:
        now[0] += seconds

    settings = ActivitySettings(
        profile="admin",
        duration=0.2,
        stop_file=tmp_path / "never",
        log_file=tmp_path / "runs.jsonl",
        sandbox_dir=tmp_path / "sandbox",
        seed=3,
        dry_run=True,
        time_scale=0.01,
    )
    end = run_activity(
        settings,
        runner=runner,
        clock=lambda: now[0],
        wall_clock=lambda: now[0],
        sleeper=sleeper,
        printer=printed.append,
    )
    assert end["stop_reason"] == "duration"
    assert calls == []
    assert end["planned"] > 0 and end["executed"] == 0
    assert any(line.startswith("[dry-run]") for line in printed)


def test_unknown_profile_raises(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        run_activity(ActivitySettings(profile="attacker", log_file=tmp_path / "l", stop_file=tmp_path / "s"))
