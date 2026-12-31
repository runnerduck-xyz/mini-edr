"""Attack simulation package tests (safe sandboxed lab simulations)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from attacks.run import build_parser, execute_scenario, main, validate_lab_ip
from attacks.scenarios import (
    A10_DELAYS,
    SCENARIOS,
    AttackContext,
    get_scenario,
    list_scenarios,
)
from eval.simulator import ATTACK_SCENARIOS


def _context(tmp_path: Path) -> AttackContext:
    return AttackContext(
        run_dir=tmp_path / "sandbox" / "run",
        lab_ip="127.0.0.1",
        http_port=18080,
        callback_port=18443,
        reverse_port=14444,
    )


def test_all_simulator_scenarios_have_a_safe_attack_definition(tmp_path: Path) -> None:
    scenarios = list_scenarios()
    assert [s.id for s in scenarios] == sorted(ATTACK_SCENARIOS)
    assert len(scenarios) == 11
    for scenario in scenarios:
        assert scenario.short_id.startswith("A")
        assert scenario.title
        assert scenario.techniques
        assert all(t.startswith("T") for t in scenario.techniques)
        assert isinstance(scenario.expected_detections, tuple)
        plan = scenario.plan(_context(tmp_path))
        assert plan.steps, scenario.id
        # Commands only use sandbox paths / lab IP variables, never hard-coded public hosts.
        joined = "\n".join([*plan.steps, *plan.cleanup, *plan.files.keys()])
        assert "8.8.8.8" not in joined
        assert "45.33.32.156" not in joined
    # Every short id resolves to the same scenario as the full id and the slug.
    assert get_scenario("A04") is get_scenario("A04_download_exec_connect")
    assert get_scenario("download_exec_connect") is get_scenario("A04")
    with pytest.raises(ValueError, match="unknown scenario"):
        get_scenario("A99")


def test_a10_plan_uses_slow_delays_and_a06_is_a_burst(tmp_path: Path) -> None:
    a10 = get_scenario("A10").plan(_context(tmp_path))
    sleeps = [step for step in a10.steps if step.startswith("sleep ")]
    assert f"sleep {A10_DELAYS[0]:g}" in sleeps
    assert f"sleep {A10_DELAYS[1]:g}" in sleeps
    assert all(delay >= 30.0 for delay in A10_DELAYS)
    a06 = get_scenario("A06").plan(_context(tmp_path))
    assert not any(step.startswith("sleep ") for step in a06.steps)
    assert any("whoami" == step for step in a06.steps)


def test_a02_backs_up_and_restores_the_user_crontab(tmp_path: Path) -> None:
    plan = get_scenario("A02").plan(_context(tmp_path))
    assert any("crontab -l" in step for step in plan.steps)
    assert any("crontab -" in step for step in plan.steps)
    assert any("crontab -r" in step for step in plan.cleanup)


@pytest.mark.parametrize(
    "value", ["127.0.0.1", "10.0.0.5", "172.16.4.2", "192.168.150.10", "::1", "fd00::1"]
)
def test_validate_lab_ip_accepts_loopback_and_private(value: str) -> None:
    assert validate_lab_ip(value) == value


@pytest.mark.parametrize(
    "value", ["8.8.8.8", "45.33.32.156", "203.0.113.10", "2001:4860:4860::8888", "not-an-ip", ""]
)
def test_validate_lab_ip_refuses_public_or_invalid(value: str) -> None:
    with pytest.raises(ValueError, match="lab IP|refusing non-RFC1918"):
        validate_lab_ip(value)


def test_parser_defaults_and_listing(capsys: pytest.CaptureFixture[str]) -> None:
    args = build_parser().parse_args([])
    assert args.lab_ip == "127.0.0.1"
    assert str(args.sandbox).replace("\\", "/").endswith("/tmp/edr_sandbox")
    assert args.dry_run is False
    assert args.keep is False

    assert main(["--list"]) == 0
    out = capsys.readouterr().out
    for scenario in SCENARIOS:
        assert scenario.id in out


def test_dry_run_prints_commands_and_touches_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sandbox = tmp_path / "sandbox"
    log = tmp_path / "attack_runs.jsonl"
    assert (
        main(
            [
                "--scenario",
                "A04",
                "--lab-ip",
                "127.0.0.1",
                "--sandbox",
                str(sandbox),
                "--log",
                str(log),
                "--dry-run",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "[dry-run] A04_download_exec_connect" in out
    assert "expected detections: R002, R004, C001" in out
    assert "curl -fsS" in out
    assert "chmod +x" in out
    assert "[cleanup] $" in out
    assert not sandbox.exists()
    assert not log.exists()


def test_refuses_public_lab_ip_before_doing_anything(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sandbox = tmp_path / "sandbox"
    assert (
        main(
            [
                "--scenario",
                "A01",
                "--lab-ip",
                "8.8.8.8",
                "--sandbox",
                str(sandbox),
                "--dry-run",
            ]
        )
        == 2
    )
    err = capsys.readouterr().err
    assert "refusing non-RFC1918 lab IP" in err
    assert not sandbox.exists()
    assert main(["--dry-run"]) == 2


def test_execute_with_fake_runner_logs_start_end_and_cleans_up(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    log = tmp_path / "attack_runs.jsonl"
    calls: list[tuple[str, str]] = []

    def fake_runner(command, env, cwd, timeout):
        calls.append((command, env["HOME"]))
        assert Path(env["EDR_SANDBOX"]) == cwd
        assert env["LAB_IP"] == "127.0.0.1"
        return 0, f"ran: {command.split()[0]}", ""

    printed: list[str] = []
    result = execute_scenario(
        "A06_recon_burst",
        sandbox=sandbox,
        lab_ip="127.0.0.1",
        log_path=log,
        run_command=fake_runner,
        printer=printed.append,
        run_id="a" * 32,
    )
    scenario = get_scenario("A06_recon_burst")
    plan = scenario.plan(_context(tmp_path))
    assert [c[0] for c in calls] == list(plan.steps) + list(plan.cleanup)
    assert all(Path(home).is_absolute() for _, home in calls)
    assert result["dry_run"] is False
    assert result["cleaned_up"] is True
    assert not Path(result["sandbox"]).exists()
    assert [row["returncode"] for row in result["commands"]] == [0] * len(calls)

    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert [r["event"] for r in records] == ["start", "end"]
    start, end = records
    assert start["run_id"] == end["run_id"] == "a" * 32
    assert start["scenario"] == "A06_recon_burst"
    assert start["techniques"] == list(scenario.techniques)
    assert start["expected_detections"] == list(scenario.expected_detections)
    assert start["short_id"] == "A06"
    assert start["dry_run"] is False
    assert end["cleaned_up"] is True
    assert end["kept_dir"] is None
    assert end["exit_codes"] == [0] * len(calls)
    assert end["duration_seconds"] >= 0
    assert any("cleaned_up=True" in line for line in printed)

    # A second run appends (never overwrites) start/end records.
    execute_scenario(
        "A06_recon_burst",
        sandbox=sandbox,
        lab_ip="127.0.0.1",
        log_path=log,
        run_command=fake_runner,
        printer=printed.append,
        run_id="b" * 32,
    )
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert [r["event"] for r in records] == ["start", "end", "start", "end"]
    assert {r["run_id"] for r in records} == {"a" * 32, "b" * 32}


def test_keep_keeps_sandbox_but_still_cleans_up_servers(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    log = tmp_path / "attack_runs.jsonl"
    calls: list[str] = []

    def fake_runner(command, env, cwd, timeout):
        calls.append(command)
        return 0, "", ""

    result = execute_scenario(
        "A04_download_exec_connect",
        sandbox=sandbox,
        lab_ip="127.0.0.1",
        log_path=log,
        keep=True,
        run_command=fake_runner,
        printer=lambda line: None,
    )
    run_dir = Path(result["sandbox"])
    assert result["cleaned_up"] is False
    assert run_dir.exists()
    assert (run_dir / "www" / "payload.sh").exists()
    assert (run_dir / "home").is_dir()
    # Cleanup commands (stop HTTP/callback servers) still ran.
    assert any("kill" in command for command in calls)
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert records[-1]["event"] == "end"
    assert records[-1]["kept_dir"] == str(run_dir)
    assert records[-1]["cleaned_up"] is False


def test_nonzero_exit_codes_are_recorded_not_raised(tmp_path: Path) -> None:
    log = tmp_path / "attack_runs.jsonl"

    def failing_runner(command, env, cwd, timeout):
        return 127, "", "command not found"

    result = execute_scenario(
        "A06_recon_burst",
        sandbox=tmp_path / "sandbox",
        log_path=log,
        run_command=failing_runner,
        printer=lambda line: None,
    )
    assert all(row["returncode"] == 127 for row in result["commands"])
    assert result["cleaned_up"] is True
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert records[-1]["exit_codes"] == [127] * len(result["commands"])


def test_dry_run_does_not_require_linux_or_bash(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    result = execute_scenario(
        "A05",
        sandbox=tmp_path / "sandbox",
        dry_run=True,
        printer=lambda line: None,
    )
    assert result["dry_run"] is True
    if sys.platform != "linux":
        # Real execution is refused on non-Linux platforms (no WSL/Windows bash).
        with pytest.raises(RuntimeError, match="need Linux"):
            execute_scenario(
                "A05",
                sandbox=tmp_path / "sandbox",
                log_path=tmp_path / "log.jsonl",
                printer=lambda line: None,
            )
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr("shutil.which", lambda name: None)
    # Real execution without bash fails clearly instead of crashing.
    with pytest.raises(RuntimeError, match="bash not found"):
        execute_scenario(
            "A05",
            sandbox=tmp_path / "sandbox",
            log_path=tmp_path / "log.jsonl",
            printer=lambda line: None,
        )


@pytest.mark.skipif(sys.platform != "linux", reason="attack simulations run with bash on Linux")
def test_real_a06_execution_on_linux(tmp_path: Path) -> None:
    log = tmp_path / "attack_runs.jsonl"
    result = execute_scenario(
        "A06_recon_burst",
        sandbox=tmp_path / "sandbox",
        lab_ip="127.0.0.1",
        log_path=log,
        printer=lambda line: None,
    )
    assert [row["returncode"] for row in result["commands"]] == [0] * len(result["commands"])
    assert result["cleaned_up"] is True
    assert not Path(result["sandbox"]).exists()
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert [r["event"] for r in records] == ["start", "end"]
