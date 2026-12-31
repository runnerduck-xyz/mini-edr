"""Run one safe attack simulation and log start/end records to data/attack_runs.jsonl.

Usage:
    python -m attacks.run --list
    python -m attacks.run --scenario A04 --dry-run
    python -m attacks.run --scenario A06
    python -m attacks.run --scenario A04 --lab-ip 127.0.0.1 --keep

Safety:
- Commands run with ``HOME`` inside a per-run sandbox folder (default under
  ``/tmp/edr_sandbox``) and ``cwd`` = that folder; the folder is removed afterwards
  unless ``--keep``.
- ``--lab-ip`` must be loopback or RFC1918; anything else is refused before any
  command runs.
- Real execution runs only on Linux with bash. ``--dry-run`` only prints the plan and
  touches neither the disk nor the log.
- A02 temporarily adds one line to the invoking user's crontab and restores it in
  its cleanup steps.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from attacks.scenarios import (
    AttackContext,
    AttackScenario,
    ScenarioPlan,
    get_scenario,
    list_scenarios,
)

DEFAULT_SANDBOX = Path("/tmp/edr_sandbox")
DEFAULT_LAB_IP = "127.0.0.1"
_RFC1918_V4 = tuple(
    ipaddress.ip_network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_ULA_V6 = ipaddress.ip_network("fc00::/7")

CommandRunner = Callable[[str, dict[str, str], Path, float], tuple[int, str, str]]


def _now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def validate_lab_ip(value: str) -> str:
    """Accept loopback or RFC1918 addresses only; raise ValueError otherwise."""
    text = str(value).strip()
    try:
        address = ipaddress.ip_address(text)
    except ValueError as exc:
        raise ValueError(f"lab IP {value!r} is not a valid IP address") from exc
    if address.is_loopback:
        return text
    if address.version == 4 and any(address in network for network in _RFC1918_V4):
        return text
    if address.version == 6 and address in _ULA_V6:
        return text
    raise ValueError(
        f"refusing non-RFC1918 lab IP {value!r}: only loopback or RFC1918 targets are allowed"
    )


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _remove_tree(path: Path, *, attempts: int = 10, delay: float = 0.3) -> None:
    """Remove the sandbox; retry briefly because Windows releases handles late."""
    for attempt in range(attempts):
        if not path.exists():
            return
        try:
            shutil.rmtree(path)
            return
        except OSError:
            if attempt == attempts - 1:
                return
            time.sleep(delay)


def _run_bash_command(
    command: str, env: dict[str, str], cwd: Path, timeout: float
) -> tuple[int, str, str]:
    try:
        completed = subprocess.run(
            ["bash", "-c", command],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return completed.returncode, completed.stdout, completed.stderr
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        message = f"timeout after {timeout:g}s"
        return 124, stdout, f"{stderr}\n{message}".strip()


def _append_log(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")


def _default_log_path() -> Path:
    from agent.config import load_config

    return Path(load_config()["attack_log_path"])


def _write_plan_files(run_dir: Path, plan: ScenarioPlan) -> list[Path]:
    written: list[Path] = []
    for relative, content in plan.files.items():
        target = run_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        written.append(target)
    return written


def _plan_rows(plan: ScenarioPlan) -> list[dict[str, Any]]:
    rows = [
        {"phase": "step", "command": command, "returncode": None}
        for command in plan.steps
    ]
    rows.extend(
        {"phase": "cleanup", "command": command, "returncode": None}
        for command in plan.cleanup
    )
    return rows


def execute_scenario(
    scenario: AttackScenario | str,
    *,
    sandbox: str | Path = DEFAULT_SANDBOX,
    lab_ip: str = DEFAULT_LAB_IP,
    log_path: str | Path | None = None,
    dry_run: bool = False,
    keep: bool = False,
    timeout: float = 180.0,
    run_command: CommandRunner | None = None,
    printer: Callable[[str], None] = print,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Execute (or dry-run) one scenario; returns a summary dict.

    `run_command` is injectable so tests can exercise the logging and cleanup flow
    without bash.
    """
    scenario_obj = get_scenario(scenario) if isinstance(scenario, str) else scenario
    resolved_ip = validate_lab_ip(lab_ip)
    resolved_run_id = run_id or uuid.uuid4().hex
    run_dir = Path(sandbox) / f"run_{scenario_obj.id}_{resolved_run_id[:8]}"
    context = AttackContext(
        run_dir=run_dir,
        lab_ip=resolved_ip,
        http_port=_free_port(),
        callback_port=_free_port(),
        reverse_port=_free_port(),
    )
    plan = scenario_obj.plan(context)

    if dry_run:
        printer(f"[dry-run] {scenario_obj.id}: {scenario_obj.title}")
    else:
        printer(f"[attack] {scenario_obj.id}: {scenario_obj.title} (run_id={resolved_run_id})")
    printer(
        f"  techniques: {', '.join(scenario_obj.techniques) or '-'} | "
        f"expected detections: {', '.join(scenario_obj.expected_detections) or '(none)'}"
    )
    if scenario_obj.notes:
        printer(f"  notes: {scenario_obj.notes}")
    printer(
        f"  ports: HTTP_PORT={context.http_port} CALLBACK_PORT={context.callback_port} "
        f"REVERSE_PORT={context.reverse_port} | lab_ip={resolved_ip}"
    )
    if dry_run:
        printer(f"  sandbox (would be created and removed): {run_dir}")
        for relative, content in plan.files.items():
            printer(f"  file: {run_dir / relative} ({len(content)} chars)")
        for command in plan.steps:
            printer(f"  $ {command}")
        for command in plan.cleanup:
            printer(f"  [cleanup] $ {command}")
        return {
            "run_id": resolved_run_id,
            "scenario": scenario_obj.id,
            "dry_run": True,
            "sandbox": str(run_dir),
            "commands": _plan_rows(plan),
            "cleaned_up": None,
            "log_path": None,
        }

    executor: CommandRunner = run_command or _run_bash_command
    if run_command is None:
        if sys.platform != "linux":
            raise RuntimeError(
                f"attack simulations need Linux (bash); current platform is {sys.platform!r}. "
                "Use --dry-run to print the command plan."
            )
        if shutil.which("bash") is None:
            raise RuntimeError(
                "bash not found: attack simulations need a Linux shell (use --dry-run elsewhere)"
            )
    resolved_log = Path(log_path) if log_path is not None else _default_log_path()

    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "home").mkdir(parents=True, exist_ok=True)
    _write_plan_files(run_dir, plan)

    env: dict[str, str] = {
        **os.environ,
        "HOME": str(run_dir / "home"),
        "EDR_SANDBOX": str(run_dir),
        "LAB_IP": resolved_ip,
        "HTTP_PORT": str(context.http_port),
        "CALLBACK_PORT": str(context.callback_port),
        "REVERSE_PORT": str(context.reverse_port),
        "RUN_ID": resolved_run_id,
    }
    started_at = _now_iso()
    started = time.perf_counter()
    start_record: dict[str, Any] = {
        "event": "start",
        "run_id": resolved_run_id,
        "scenario": scenario_obj.id,
        "short_id": scenario_obj.short_id,
        "title": scenario_obj.title,
        "techniques": list(scenario_obj.techniques),
        "expected_detections": list(scenario_obj.expected_detections),
        "lab_ip": resolved_ip,
        "sandbox": str(run_dir),
        "ports": {
            "http": context.http_port,
            "callback": context.callback_port,
            "reverse": context.reverse_port,
        },
        "started_at": started_at,
        "dry_run": False,
    }
    _append_log(resolved_log, start_record)

    command_results: list[dict[str, Any]] = []
    cleaned_up = False
    end_record: dict[str, Any] = {}

    def run_step(command: str, phase: str) -> None:
        returncode, stdout, stderr = executor(command, env, run_dir, timeout)
        command_results.append(
            {
                "phase": phase,
                "command": command,
                "returncode": returncode,
                "stdout": stdout[-2000:],
                "stderr": stderr[-2000:],
            }
        )
        prefix = "[cleanup] " if phase == "cleanup" else ""
        printer(f"  [{returncode}] {prefix}$ {command}")
        if stdout.strip():
            printer(f"      stdout: {stdout.strip()[:400]}")
        if stderr.strip():
            printer(f"      stderr: {stderr.strip()[:400]}")

    try:
        for command in plan.steps:
            run_step(command, "step")
    finally:
        for command in plan.cleanup:
            run_step(command, "cleanup")
        if keep:
            printer(f"  kept sandbox: {run_dir}")
        else:
            _remove_tree(run_dir)
            cleaned_up = not run_dir.exists()
        finished_at = _now_iso()
        duration = round(time.perf_counter() - started, 3)
        end_record = {
            "event": "end",
            "run_id": resolved_run_id,
            "scenario": scenario_obj.id,
            "finished_at": finished_at,
            "duration_seconds": duration,
            "commands": [row["command"] for row in command_results],
            "exit_codes": [row["returncode"] for row in command_results],
            "cleaned_up": cleaned_up,
            "kept_dir": str(run_dir) if keep else None,
        }
        _append_log(resolved_log, end_record)
        printer(
            f"  finished in {duration}s | cleaned_up={cleaned_up} | log={resolved_log}"
        )

    return {
        "run_id": resolved_run_id,
        "scenario": scenario_obj.id,
        "dry_run": False,
        "sandbox": str(run_dir),
        "commands": command_results,
        "cleaned_up": cleaned_up,
        "log_path": str(resolved_log),
        "start": start_record,
        "end": end_record,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run a safe mini-edr lab attack simulation inside a sandbox"
    )
    parser.add_argument("--list", action="store_true", help="list scenarios and exit")
    parser.add_argument(
        "--scenario",
        default=None,
        help="scenario id, e.g. A01 or A04_download_exec_connect",
    )
    parser.add_argument(
        "--lab-ip",
        default=DEFAULT_LAB_IP,
        help="loopback or RFC1918 address the sandbox services bind to (default 127.0.0.1)",
    )
    parser.add_argument(
        "--sandbox",
        type=Path,
        default=DEFAULT_SANDBOX,
        help="sandbox root (default /tmp/edr_sandbox)",
    )
    parser.add_argument(
        "--log",
        type=Path,
        default=None,
        help="attack run log (default: config attack_log_path, data/attack_runs.jsonl)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the commands without running anything (no files, no log)",
    )
    parser.add_argument(
        "--keep", action="store_true", help="keep the per-run sandbox directory"
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=180.0,
        help="per-command timeout in seconds (default 180)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    if args.list:
        print(f"{'id':<28} {'techniques':<38} expected detections")
        for scenario in list_scenarios():
            print(
                f"{scenario.id:<28} {','.join(scenario.techniques):<38} "
                f"{', '.join(scenario.expected_detections) or '-'}"
            )
        return 0
    if not args.scenario:
        print("error: provide --scenario <id> (or --list)", file=sys.stderr)
        return 2
    try:
        result = execute_scenario(
            args.scenario,
            sandbox=args.sandbox,
            lab_ip=args.lab_ip,
            log_path=args.log,
            dry_run=args.dry_run,
            keep=args.keep,
            timeout=args.timeout,
        )
    except (ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not result["dry_run"]:
        exit_codes = [row["returncode"] for row in result["commands"]]
        print(
            f"scenario={result['scenario']} run_id={result['run_id']} "
            f"exit_codes={exit_codes} cleaned_up={result['cleaned_up']} "
            f"log={result['log_path']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
