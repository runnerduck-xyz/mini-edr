"""Safe benign activity generator for building baseline data on a host.

Runs ordinary office/developer/admin commands inside a sandbox work directory, with
human-like random command gaps, work sessions and idle pauses. It never deletes user
files or changes system configuration. Stop it by creating the stop file, sending
Ctrl+C, or passing --duration seconds. Each run appends its start and end records to
data/benign_runs.jsonl so evaluation can use the time windows as benign ground truth.

Usage:
    python scripts/benign_activity.py --profile developer --duration 3600
    python scripts/benign_activity.py --profile admin        # runs until stop file
    python scripts/benign_activity.py --profile office-user --dry-run --duration 5
"""

from __future__ import annotations

import argparse
import json
import random
import shlex
import shutil
import socket
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent.config import load_config  # noqa: E402

PROFILES = ("office-user", "developer", "admin")
DEFAULT_SANDBOX = "/tmp/edr_sandbox"
DEFAULT_WEB_TARGET = "http://localhost/"


def _which(name: str) -> str:
    return shutil.which(name) or name


def default_targets() -> tuple[str, str]:
    """Backend and local web target from config.yaml."""
    config = load_config()
    return (
        str(config["backend_url"]).rstrip("/"),
        str(config.get("benign_web_target", DEFAULT_WEB_TARGET)),
    )


def commands_for_profile(
    profile: str,
    workdir: Path,
    rng: random.Random,
    *,
    backend_url: str | None = None,
    web_target: str | None = None,
) -> list[tuple[str, list[str]]]:
    """Return safe (label, argv) commands for one profile."""
    if backend_url is None or web_target is None:
        config_backend, config_web = default_targets()
        backend_url = backend_url or config_backend
        web_target = web_target or config_web
    health_url = f"{backend_url.rstrip('/')}/health"
    python = _which("python3")
    if profile == "office-user":
        return [
            ("ls", ["ls", "-la", str(workdir)]),
            ("ps", ["ps", "aux"]),
            ("df", ["df", "-h"]),
            ("git", ["git", "status"]),
            ("python", [python, "-c", f"print('hello {rng.randint(1, 999)}')"]),
            ("curl-health", ["curl", "-s", "--max-time", "2", health_url]),
        ]
    if profile == "developer":
        hello = workdir / "hello.c"
        return [
            ("git", ["git", "status"]),
            ("git-log", ["git", "log", "-n", "3"]),
            ("python", [python, "-c", f"print(sum(range({rng.randint(5, 50)})))"]),
            ("curl-health", ["curl", "-s", "--max-time", "2", health_url]),
            ("curl-localhost", ["curl", "-s", "--max-time", "2", web_target]),
            ("gcc", ["gcc", str(hello), "-o", str(workdir / "hello")]),
            ("tar", ["tar", "-czf", str(workdir / "archive.tgz"), str(hello)]),
            ("gzip", ["gzip", "-k", "-f", str(hello)]),
            ("grep", ["grep", "-r", "hello", str(workdir)]),
            ("ls", ["ls", "-la", str(workdir)]),
        ]
    if profile == "admin":
        return [
            ("systemctl", ["systemctl", "status", "sshd"]),
            ("journalctl", ["journalctl", "-n", str(rng.choice([5, 10, 20]))]),
            ("pip", [_which("pip"), "list"]),
            ("sudo", ["sudo", "-n", "true"]),
            ("ps", ["ps", "-ef"]),
            ("ls", ["ls", "-la", str(workdir)]),
        ]
    raise ValueError(f"unknown profile {profile!r}; choose from {', '.join(PROFILES)}")


def prepare_sandbox(profile: str, sandbox_dir: Path, *, runner: Callable[..., Any]) -> Path:
    """Create a per-run work directory with a small compilable hello world program."""
    sandbox_dir = Path(sandbox_dir)
    workdir = sandbox_dir / f"benign_{profile.replace('-', '_')}_{uuid.uuid4().hex[:8]}"
    workdir.mkdir(parents=True, exist_ok=True)
    (workdir / "hello.c").write_text(
        '#include <stdio.h>\nint main(void) { printf("hello\\n"); return 0; }\n',
        encoding="utf-8",
    )
    # A tiny git repo makes git status/log meaningful; failures are harmless.
    try:
        runner(
            ["git", "init", "-q"],
            cwd=str(workdir),
            timeout=5,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        pass
    return workdir


@dataclass
class ActivitySettings:
    profile: str = "office-user"
    duration: float = 0.0  # 0 = until stop file / Ctrl+C
    stop_file: Path = Path("data/benign.stop")
    log_file: Path = Path("data/benign_runs.jsonl")
    sandbox_dir: Path = Path(DEFAULT_SANDBOX)
    seed: int | None = None
    dry_run: bool = False
    time_scale: float = 1.0
    backend_url: str = ""
    web_target: str = ""


def resolve_targets(settings: ActivitySettings) -> tuple[str, str]:
    if settings.backend_url and settings.web_target:
        return settings.backend_url, settings.web_target
    config_backend, config_web = default_targets()
    return (
        settings.backend_url or config_backend,
        settings.web_target or config_web,
    )


def _append_log(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


def run_activity(
    settings: ActivitySettings,
    *,
    runner: Callable[..., Any] = subprocess.run,
    clock: Callable[[], float] = time.monotonic,
    wall_clock: Callable[[], float] = time.time,
    sleeper: Callable[[float], None] = time.sleep,
    printer: Callable[[str], None] = print,
) -> dict[str, Any]:
    """Run benign commands until duration/stop file/Ctrl+C; returns the end record."""
    rng = random.Random(settings.seed)
    if settings.profile not in PROFILES:
        raise ValueError(f"unknown profile {settings.profile!r}")
    backend_url, web_target = resolve_targets(settings)

    from datetime import datetime, timezone

    def wall_iso() -> str:
        return (
            datetime.fromtimestamp(wall_clock(), tz=timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )

    run_id = uuid.uuid4().hex
    start_wall = wall_clock()
    start_mono = clock()
    deadline = None if settings.duration <= 0 else start_mono + settings.duration
    stop_file = Path(settings.stop_file)
    log_file = Path(settings.log_file)
    run_info = {
        "event": "start",
        "run_id": run_id,
        "profile": settings.profile,
        "host": socket.gethostname(),
        "pid": __import__("os").getpid(),
        "ts": wall_iso(),
        "dry_run": settings.dry_run,
    }
    _append_log(log_file, run_info)

    workdir = Path(settings.sandbox_dir)
    if not settings.dry_run:
        workdir = prepare_sandbox(settings.profile, Path(settings.sandbox_dir), runner=runner)
    else:
        workdir.mkdir(parents=True, exist_ok=True)

    executed = 0
    failures = 0
    planned = 0
    stop_reason = "duration"

    def time_left() -> float | None:
        if deadline is None:
            return None
        return deadline - clock()

    def sleep_between(seconds: float) -> bool:
        """Sleep scaled; return False when the loop should end."""
        remaining = time_left()
        delay = max(0.0, seconds * settings.time_scale)
        if remaining is not None:
            if remaining <= 0:
                return False
            delay = min(delay, max(0.0, remaining))
        if delay > 0:
            sleeper(delay)
        return time_left() is None or time_left() > 0

    try:
        while True:
            if stop_file.exists():
                stop_reason = "stop_file"
                break
            remaining = time_left()
            if remaining is not None and remaining <= 0:
                stop_reason = "duration"
                break

            commands = commands_for_profile(
                settings.profile,
                workdir,
                rng,
                backend_url=backend_url,
                web_target=web_target,
            )
            session_len = rng.randint(2, min(6, len(commands)))
            for _ in range(session_len):
                if stop_file.exists():
                    stop_reason = "stop_file"
                    break
                remaining = time_left()
                if remaining is not None and remaining <= 0:
                    stop_reason = "duration"
                    break
                label, argv = commands[rng.randrange(len(commands))]
                planned += 1
                if settings.dry_run:
                    printer(f"[dry-run] ({settings.profile}) {shlex.join(argv)}")
                else:
                    try:
                        runner(
                            argv,
                            cwd=str(workdir),
                            timeout=5,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                        executed += 1
                    except (OSError, subprocess.SubprocessError):
                        failures += 1
                    printer(f"[{settings.profile}] {label}")
                if not sleep_between(rng.uniform(0.5, 3.0)):
                    stop_reason = "duration"
                    break
            else:
                # Idle period between work sessions.
                if not sleep_between(rng.uniform(5.0, 20.0)):
                    stop_reason = "duration"
                    break
                continue
            break
    except KeyboardInterrupt:
        stop_reason = "interrupted"

    end_record = {
        **run_info,
        "event": "end",
        "ts": wall_iso(),
        "end_ts": wall_iso(),
        "start_ts": run_info["ts"],
        "duration_s": round(max(0.0, wall_clock() - start_wall), 3),
        "executed": executed,
        "planned": planned,
        "failures": failures,
        "stop_reason": stop_reason,
    }
    _append_log(log_file, end_record)
    return end_record


def main(argv: Sequence[str] | None = None) -> int:
    config = load_config()
    parser = argparse.ArgumentParser(description="Safe benign activity generator")
    parser.add_argument("--profile", choices=PROFILES, default="office-user")
    parser.add_argument(
        "--duration", type=float, default=0.0, help="seconds to run (0 = until stop file)"
    )
    parser.add_argument("--stop-file", type=Path, default=None)
    parser.add_argument("--log-file", type=Path, default=None)
    parser.add_argument("--sandbox-dir", type=Path, default=Path(DEFAULT_SANDBOX))
    parser.add_argument(
        "--backend-url",
        default=None,
        help="backend base URL for the curl health check (default: config.yaml backend_url)",
    )
    parser.add_argument(
        "--web-target",
        default=None,
        help="local web URL for the curl activity (default: config.yaml benign_web_target)",
    )
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--dry-run", action="store_true", help="print commands, do not run them")
    parser.add_argument(
        "--time-scale",
        type=float,
        default=1.0,
        help="multiplier for sleeps (use <1 only for quick tests/demos)",
    )
    args = parser.parse_args(argv)

    settings = ActivitySettings(
        profile=args.profile,
        duration=args.duration,
        stop_file=args.stop_file
        or Path(config.get("benign_log_path", "data/benign_runs.jsonl")).parent / "benign.stop",
        log_file=args.log_file or Path(config["benign_log_path"]),
        sandbox_dir=args.sandbox_dir,
        seed=args.seed,
        dry_run=args.dry_run,
        time_scale=max(0.0, args.time_scale),
        backend_url=args.backend_url
        or str(config.get("backend_url", "")),
        web_target=args.web_target
        or str(config.get("benign_web_target", DEFAULT_WEB_TARGET)),
    )
    end = run_activity(settings)
    print(
        f"benign activity ended: profile={end['profile']} reason={end['stop_reason']} "
        f"executed={end['executed']} planned={end['planned']} failures={end['failures']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
