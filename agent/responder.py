"""Executes response actions on this host. Dry-run by default, never remove that default.

Actions are fetched from the backend (`GET /commands?host=...`) and results posted to
`POST /responses/{id}/result`. Safety guards:
- kill_process: refuses pid 1, the agent itself and its ancestors, and kernel threads;
  re-reads /proc/<pid>/stat + /proc/<pid>/exe and verifies both the start time and the
  expected executable path from the process row before SIGKILL (PIDs are reused after
  exit, exe can be swapped by path tricks).
- quarantine_file: rejects any symlink component, resolves the path strictly, requires
  the resolved file inside configured tmp_dirs, hashes/moves with O_NOFOLLOW, sha256
  must match, then moves to quarantine_dir, chmod 000 and appends an audit record.
- isolate_host: nftables ruleset allowing only loopback + the backend IP, auto-revert
  after N minutes (default 10). Real isolation also needs --i-understand.

Usage:
    python -m agent.responder --once                    # dry-run, poll and print
    python -m agent.responder --loop --enforce          # real kill/quarantine
    python -m agent.responder --loop --enforce --i-understand  # allow isolation too
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import ipaddress
import json
import os
import signal
import stat
import socket
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from agent.config import load_config

DEFAULT_TMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")
DEFAULT_PROC_ROOT = "/proc"
ISOLATE_TABLE = "edr_isolate"
DEFAULT_REVERT_MINUTES = 10.0
START_TIME_TOLERANCE = 0.01


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _now_monotonic_epoch() -> float:
    return time.time()


def parse_process_key(process_key: str) -> tuple[str, int, float] | None:
    parts = process_key.rsplit(":", 2)
    if len(parts) != 3:
        return None
    host, raw_pid, raw_start = parts
    try:
        return host, int(raw_pid), float(raw_start)
    except ValueError:
        return None


# ---- /proc start-time guard --------------------------------------------------------


def _read_boot_time(proc_root: str | Path) -> int:
    text = (Path(proc_root) / "stat").read_text(encoding="utf-8")
    for line in text.splitlines():
        if line.startswith("btime "):
            return int(line.split()[1])
    raise ValueError("btime not found in /proc/stat")


def read_proc_start_time(
    pid: int,
    *,
    proc_root: str | Path = DEFAULT_PROC_ROOT,
    clock_ticks: int | None = None,
) -> float | None:
    """Return the process start time in epoch seconds from /proc, or None.

    Matches psutil.Process.create_time() / process_key formatting: btime + starttime/HZ
    rounded to milliseconds. Field 2 (comm) can contain spaces/parentheses, so parse
    after the last ')'.
    """
    try:
        stat_text = (Path(proc_root) / str(pid) / "stat").read_text(encoding="utf-8")
        boot_time = _read_boot_time(proc_root)
    except (OSError, ValueError):
        return None
    closing = stat_text.rfind(")")
    if closing < 0:
        return None
    fields = stat_text[closing + 2 :].split()
    if len(fields) <= 19:
        return None
    try:
        start_ticks = int(fields[19])  # overall field 22 (starttime)
    except ValueError:
        return None
    ticks = int(clock_ticks if clock_ticks is not None else os.sysconf("SC_CLK_TCK"))
    if ticks <= 0:
        return None
    return round(boot_time + start_ticks / ticks, 3)


def _result(
    action: str,
    *,
    success: bool,
    dry_run: bool,
    detail: str,
    **extra: Any,
) -> dict[str, Any]:
    return {
        "action": action,
        "success": success,
        "dry_run": dry_run,
        "detail": detail,
        **extra,
    }


def _read_proc_ppid(pid: int, proc_root: str | Path) -> int | None:
    try:
        stat_text = (Path(proc_root) / str(pid) / "stat").read_text(encoding="utf-8")
    except OSError:
        return None
    closing = stat_text.rfind(")")
    if closing < 0:
        return None
    fields = stat_text[closing + 2 :].split()
    if len(fields) < 2:
        return None
    try:
        return int(fields[1])  # overall field 4 (ppid)
    except ValueError:
        return None


def _ancestor_pids(pid: int, proc_root: str | Path, *, limit: int = 64) -> set[int]:
    ancestors: set[int] = set()
    current = pid
    for _ in range(limit):
        parent = _read_proc_ppid(current, proc_root)
        if parent is None or parent <= 0 or parent == current or parent in ancestors:
            break
        ancestors.add(parent)
        if parent == 1:
            break
        current = parent
    return ancestors


def _read_proc_exe(pid: int, proc_root: str | Path) -> str | None:
    try:
        return os.readlink(Path(proc_root) / str(pid) / "exe")
    except OSError:
        return None


def safe_kill_process(
    params: dict[str, Any],
    *,
    enforce: bool = False,
    proc_root: str | Path = DEFAULT_PROC_ROOT,
    clock_ticks: int | None = None,
    kill_fn: Callable[[int, int], Any] | None = None,
) -> dict[str, Any]:
    """Kill one process only if /proc confirms identity (start time + exe)."""
    process_key = str(params.get("process_key") or "")
    raw_pid = params.get("pid")
    raw_start = params.get("start_time")
    expected_exe = str(params.get("exe") or "").strip()
    parsed = parse_process_key(process_key) if process_key else None
    if parsed is not None:
        if raw_pid is None:
            raw_pid = parsed[1]
        if raw_start is None:
            raw_start = parsed[2]
    try:
        pid = int(raw_pid)
        expected_start = float(raw_start)
    except (TypeError, ValueError):
        return _result(
            "kill_process",
            success=False,
            dry_run=not enforce,
            detail="guard: missing/invalid pid or start_time",
        )
    if pid <= 0:
        return _result(
            "kill_process",
            success=False,
            dry_run=not enforce,
            detail="guard: invalid pid",
        )
    if pid == 1:
        return _result(
            "kill_process",
            success=False,
            dry_run=not enforce,
            detail="guard: refusing to kill pid 1",
            pid=pid,
        )
    if not expected_exe:
        return _result(
            "kill_process",
            success=False,
            dry_run=not enforce,
            detail="guard: missing expected exe",
            pid=pid,
        )
    self_pid = os.getpid()
    if pid == self_pid or pid in _ancestor_pids(self_pid, proc_root):
        return _result(
            "kill_process",
            success=False,
            dry_run=not enforce,
            detail=f"guard: refusing to kill agent itself or ancestor pid {pid}",
            pid=pid,
        )
    actual_start = read_proc_start_time(
        pid, proc_root=proc_root, clock_ticks=clock_ticks
    )
    if actual_start is None:
        return _result(
            "kill_process",
            success=False,
            dry_run=not enforce,
            detail=f"guard: cannot read start time for pid {pid} (process gone?)",
            pid=pid,
            expected_start_time=expected_start,
        )
    if abs(actual_start - expected_start) > START_TIME_TOLERANCE:
        return _result(
            "kill_process",
            success=False,
            dry_run=not enforce,
            detail=(
                f"guard: pid {pid} start time mismatch "
                f"(expected {expected_start:.3f}, actual {actual_start:.3f}); PID reused"
            ),
            pid=pid,
            expected_start_time=expected_start,
            actual_start_time=actual_start,
        )
    actual_exe = _read_proc_exe(pid, proc_root)
    if actual_exe is None:
        return _result(
            "kill_process",
            success=False,
            dry_run=not enforce,
            detail=(
                f"guard: cannot read /proc/{pid}/exe "
                "(kernel thread or process gone?)"
            ),
            pid=pid,
        )
    if os.path.normpath(actual_exe) != os.path.normpath(expected_exe):
        return _result(
            "kill_process",
            success=False,
            dry_run=not enforce,
            detail=(
                f"guard: pid {pid} exe mismatch "
                f"(expected {expected_exe}, actual {actual_exe})"
            ),
            pid=pid,
            expected_exe=expected_exe,
            actual_exe=actual_exe,
        )
    if not enforce:
        return _result(
            "kill_process",
            success=True,
            dry_run=True,
            detail=(
                f"would SIGKILL pid {pid} "
                f"(start_time {actual_start:.3f}, exe {actual_exe} verified)"
            ),
            pid=pid,
            start_time=actual_start,
            exe=actual_exe,
        )
    sender = kill_fn if kill_fn is not None else os.kill
    try:
        sender(pid, signal.SIGKILL)
    except ProcessLookupError:
        return _result(
            "kill_process",
            success=False,
            dry_run=False,
            detail=f"guard: process {pid} exited before SIGKILL",
            pid=pid,
        )
    except PermissionError as exc:
        return _result(
            "kill_process",
            success=False,
            dry_run=False,
            detail=f"permission denied killing pid {pid}: {exc}",
            pid=pid,
        )
    return _result(
        "kill_process",
        success=True,
        dry_run=False,
        detail=(
            f"SIGKILL sent to pid {pid} "
            f"(start_time {actual_start:.3f}, exe {actual_exe} verified)"
        ),
        pid=pid,
        start_time=actual_start,
        exe=actual_exe,
    )


# ---- quarantine guard --------------------------------------------------------------


def _symlink_component(path: Path) -> Path | None:
    """Return the first symlink component of an absolute path, if any."""
    absolute = Path(os.path.abspath(str(path)))
    current = Path(absolute.anchor or os.sep)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            mode = os.lstat(current).st_mode
        except OSError:
            return None  # missing path is handled by strict resolve
        if stat.S_ISLNK(mode):
            return current
    return None


def _is_within(path: Path, allowed_dirs: Sequence[Path]) -> bool:
    return any(path.is_relative_to(directory) for directory in allowed_dirs)


def _sha256_file_nofollow(path: Path) -> str | None:
    digest = hashlib.sha256()
    # O_BINARY keeps Windows from translating CRLF/EOF bytes while hashing.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)
    return digest.hexdigest()


def _move_file_nofollow(source: Path, destination: Path) -> None:
    """Rename source -> destination using directory fds opened with O_NOFOLLOW."""
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    src_fd = os.open(source.parent, dir_flags)
    try:
        dst_fd = os.open(destination.parent, dir_flags)
        try:
            src_stat = os.stat(source.name, dir_fd=src_fd, follow_symlinks=False)
            if not stat.S_ISREG(src_stat.st_mode):
                raise OSError(errno.EINVAL, "source is not a regular file")
            try:
                os.rename(source.name, destination.name, src_dir_fd=src_fd, dst_dir_fd=dst_fd)
                return
            except OSError as exc:
                if exc.errno != errno.EXDEV:
                    raise
            # Cross-device quarantine: copy via O_NOFOLLOW then unlink source.
            nofollow = getattr(os, "O_NOFOLLOW", 0)
            in_fd = os.open(source.name, os.O_RDONLY | nofollow, dir_fd=src_fd)
            try:
                if not stat.S_ISREG(os.fstat(in_fd).st_mode):
                    raise OSError(errno.EINVAL, "source is not a regular file")
                out_fd = os.open(
                    destination.name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow,
                    0o600,
                    dir_fd=dst_fd,
                )
                try:
                    while True:
                        chunk = os.read(in_fd, 1024 * 1024)
                        if not chunk:
                            break
                        os.write(out_fd, chunk)
                except OSError:
                    os.close(out_fd)
                    os.unlink(destination.name, dir_fd=dst_fd)
                    raise
                os.close(out_fd)
            finally:
                os.close(in_fd)
            os.unlink(source.name, dir_fd=src_fd)
        finally:
            os.close(dst_fd)
    finally:
        os.close(src_fd)


def safe_quarantine_file(
    params: dict[str, Any],
    *,
    enforce: bool = False,
    config: dict[str, Any] | None = None,
    response_id: str | None = None,
) -> dict[str, Any]:
    """Move a tmp-dir executable to quarantine after hash verification + chmod 000."""
    cfg = config or {}
    tmp_dirs = [str(item) for item in cfg.get("tmp_dirs", DEFAULT_TMP_DIRS)]
    quarantine_dir = Path(cfg.get("quarantine_dir", "data/quarantine"))
    raw_path = str(params.get("path") or "")
    expected_sha = str(params.get("sha256") or "").lower()
    if not raw_path or not expected_sha:
        return _result(
            "quarantine_file",
            success=False,
            dry_run=not enforce,
            detail="guard: missing path or sha256",
        )
    source = Path(raw_path)
    symlink = _symlink_component(source)
    if symlink is not None:
        return _result(
            "quarantine_file",
            success=False,
            dry_run=not enforce,
            detail=f"guard: refusing path with symlink component {symlink}",
            path=str(source),
        )
    try:
        resolved = source.resolve(strict=True)
    except OSError:
        return _result(
            "quarantine_file",
            success=False,
            dry_run=not enforce,
            detail=f"guard: file not found: {source}",
            path=str(source),
        )
    allowed_resolved: list[Path] = []
    for directory in tmp_dirs:
        try:
            allowed_resolved.append(Path(directory).resolve(strict=True))
        except OSError:
            continue
    if not _is_within(resolved, allowed_resolved):
        return _result(
            "quarantine_file",
            success=False,
            dry_run=not enforce,
            detail=f"guard: resolved path is outside tmp_dirs: {source} -> {resolved}",
            path=str(source),
        )
    if not resolved.is_file() or resolved.is_symlink():
        return _result(
            "quarantine_file",
            success=False,
            dry_run=not enforce,
            detail=f"guard: file not found or not a regular file: {source}",
            path=str(source),
        )
    actual_sha = _sha256_file_nofollow(resolved)
    if actual_sha is None:
        return _result(
            "quarantine_file",
            success=False,
            dry_run=not enforce,
            detail=f"guard: cannot hash {source}",
            path=str(source),
        )
    if actual_sha != expected_sha:
        return _result(
            "quarantine_file",
            success=False,
            dry_run=not enforce,
            detail=(
                f"guard: sha256 mismatch for {source} "
                f"(expected {expected_sha[:12]}..., actual {actual_sha[:12]}...)"
            ),
            path=str(source),
            expected_sha256=expected_sha,
            actual_sha256=actual_sha,
        )

    prefix = response_id or uuid.uuid4().hex[:12]
    destination = quarantine_dir / f"{prefix}_{source.name}"
    if destination.exists():
        destination = quarantine_dir / f"{prefix}_{uuid.uuid4().hex[:8]}_{source.name}"
    planned = {
        "original_path": str(source),
        "quarantine_path": str(destination),
        "sha256": actual_sha,
        "chmod": "000",
    }
    if not enforce:
        return _result(
            "quarantine_file",
            success=True,
            dry_run=True,
            detail=f"would move {source} -> {destination} and chmod 000",
            **planned,
        )
    time_text = _now_iso()
    try:
        quarantine_dir.mkdir(parents=True, exist_ok=True)
        _move_file_nofollow(resolved, destination)
        os.chmod(destination, 0o000)
        record = {
            "event": "quarantine",
            "time": time_text,
            "response_id": response_id,
            "original_path": str(source),
            "quarantine_path": str(destination),
            "sha256": actual_sha,
            "chmod": "000",
        }
        with (quarantine_dir / "quarantine_log.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    except OSError as exc:
        # Best effort rollback so a failed chmod never loses the original file.
        if destination.exists() and not resolved.exists():
            try:
                _move_file_nofollow(destination.resolve(), resolved)
            except OSError:
                pass
        return _result(
            "quarantine_file",
            success=False,
            dry_run=False,
            detail=f"quarantine failed: {exc}",
            **planned,
        )
    return _result(
        "quarantine_file",
        success=True,
        dry_run=False,
        detail=f"quarantined {source} -> {destination} (chmod 000)",
        time=time_text,
        **planned,
    )


# ---- isolation guard ---------------------------------------------------------------


def derive_backend_ip(
    config: dict[str, Any], *, resolver: Callable[[str], str] = socket.gethostbyname
) -> str:
    """Resolve the backend IP used in the isolation ruleset (explicit config wins)."""
    explicit = str(config.get("backend_ip") or "").strip()
    hostname = explicit or urlparse(str(config.get("backend_url", ""))).hostname or "127.0.0.1"
    try:
        ipaddress.ip_address(hostname)
        return hostname
    except ValueError:
        pass
    try:
        return resolver(hostname)
    except OSError:
        return hostname


def build_isolate_ruleset(backend_ip: str) -> str:
    """nftables ruleset: default drop, allow loopback + backend IP only.

    Deliberately no conntrack exception: an already-open malicious connection must
    also be cut off. The backend IP is allowed explicitly in both directions so the
    agent can still post telemetry and poll commands.
    """
    try:
        address = ipaddress.ip_address(backend_ip)
    except ValueError as exc:
        raise ValueError(f"backend_ip must be an IP address, got {backend_ip!r}") from exc
    family = "ip" if address.version == 4 else "ip6"
    return f"""table inet {ISOLATE_TABLE} {{
    chain input {{
        type filter hook input priority 0; policy drop;
        iif "lo" accept
        {family} saddr 127.0.0.0/8 accept
        {family} saddr {address} accept
    }}
    chain output {{
        type filter hook output priority 0; policy drop;
        oif "lo" accept
        {family} daddr 127.0.0.0/8 accept
        {family} daddr {address} accept
    }}
}}
"""


def nft_commands(backend_ip: str, ruleset: str | None = None) -> list[str]:
    """Exact command strings printed in dry-run / used for logging."""
    text = (ruleset or build_isolate_ruleset(backend_ip)).rstrip()
    return [
        f"nft -f - <<'NFT'\n{text}\nNFT",
        f"nft delete table inet {ISOLATE_TABLE}",
    ]


def run_nft(args: list[str], ruleset: str | None = None) -> None:
    """Run one nft command; raise on non-zero exit."""
    result = subprocess.run(
        args,
        input=ruleset,
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise RuntimeError(f"{' '.join(args)} failed ({result.returncode}): {detail}")


class IsolationManager:
    """Applies/reverts the nftables isolation table with persisted auto-revert state."""

    def __init__(
        self,
        state_dir: str | Path,
        *,
        nft_runner: Callable[[list[str], str | None], Any] | None = None,
        clock: Callable[[], float] | None = None,
        timer_factory: Callable[[float, Callable[[], Any]], Any] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_file = self.state_dir / "isolate_state.json"
        self.log_file = self.state_dir / "responder_log.jsonl"
        self.nft_runner = nft_runner or run_nft
        self.clock = clock or _now_monotonic_epoch
        self.timer_factory = timer_factory or self._default_timer
        self._timer: Any | None = None
        self._lock = threading.Lock()

    @staticmethod
    def _default_timer(delay: float, callback: Callable[[], Any]) -> threading.Timer:
        timer = threading.Timer(delay, callback)
        timer.daemon = True
        return timer

    def _log(self, record: dict[str, Any]) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        with self.log_file.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")

    def _read_state(self) -> dict[str, Any] | None:
        if not self.state_file.exists():
            return None
        try:
            return json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def apply(
        self,
        *,
        backend_ip: str,
        revert_minutes: float = DEFAULT_REVERT_MINUTES,
        response_id: str | None = None,
        enforce: bool = False,
        i_understand: bool = False,
        printer: Callable[[str], None] = print,
    ) -> dict[str, Any]:
        ruleset = build_isolate_ruleset(backend_ip)
        commands = nft_commands(backend_ip, ruleset)
        if not enforce:
            for command in commands:
                printer(command)
            return _result(
                "isolate_host",
                success=True,
                dry_run=True,
                detail=(
                    f"would isolate host: allow loopback + {backend_ip}, "
                    f"auto-revert after {revert_minutes:g} min"
                ),
                backend_ip=backend_ip,
                revert_minutes=revert_minutes,
                ruleset=ruleset,
                commands=commands,
            )
        if not i_understand:
            return _result(
                "isolate_host",
                success=False,
                dry_run=False,
                detail="guard: isolate_host enforce requires --i-understand",
                backend_ip=backend_ip,
            )
        with self._lock:
            try:
                self.nft_runner(["nft", "-f", "-"], ruleset)
            except Exception as exc:
                return _result(
                    "isolate_host",
                    success=False,
                    dry_run=False,
                    detail=f"nftables apply failed: {exc}",
                    backend_ip=backend_ip,
                )
            applied_at = self.clock()
            revert_at = applied_at + float(revert_minutes) * 60.0
            state = {
                "response_id": response_id,
                "backend_ip": backend_ip,
                "applied_at": applied_at,
                "revert_at": revert_at,
                "revert_minutes": float(revert_minutes),
            }
            self.state_dir.mkdir(parents=True, exist_ok=True)
            self.state_file.write_text(json.dumps(state, sort_keys=True), encoding="utf-8")
            self._log(
                {
                    "event": "isolate_apply",
                    "time": _now_iso(),
                    "response_id": response_id,
                    "backend_ip": backend_ip,
                    "revert_at_epoch": revert_at,
                    "revert_minutes": float(revert_minutes),
                }
            )
            if revert_minutes > 0:
                timer = self.timer_factory(
                    float(revert_minutes) * 60.0,
                    lambda: self.revert(force=True, reason="auto"),
                )
                timer.daemon = True
                timer.start()
                self._timer = timer
            return _result(
                "isolate_host",
                success=True,
                dry_run=False,
                detail=(
                    f"isolated host (loopback + {backend_ip} allowed); "
                    f"auto-revert in {revert_minutes:g} min"
                ),
                backend_ip=backend_ip,
                applied_at=applied_at,
                revert_at=revert_at,
                revert_minutes=revert_minutes,
                commands=commands,
            )

    def revert(
        self,
        *,
        force: bool = False,
        now: float | None = None,
        reason: str = "manual",
    ) -> dict[str, Any]:
        with self._lock:
            state = self._read_state()
            if state is None:
                return _result(
                    "revert_isolation",
                    success=True,
                    dry_run=False,
                    detail="no active isolation state",
                    reverted=False,
                )
            current = self.clock() if now is None else float(now)
            if not force and current < float(state.get("revert_at", 0.0)):
                return _result(
                    "revert_isolation",
                    success=True,
                    dry_run=False,
                    detail="isolation revert not due yet",
                    reverted=False,
                    revert_at=state.get("revert_at"),
                )
            try:
                self.nft_runner(["nft", "delete", "table", "inet", ISOLATE_TABLE], None)
            except Exception as exc:
                self._log(
                    {
                        "event": "isolate_revert_failed",
                        "time": _now_iso(),
                        "reason": reason,
                        "error": str(exc),
                    }
                )
                return _result(
                    "revert_isolation",
                    success=False,
                    dry_run=False,
                    detail=f"nftables revert failed: {exc}",
                    reverted=False,
                )
            self.state_file.unlink(missing_ok=True)
            self._log(
                {
                    "event": "isolate_revert",
                    "time": _now_iso(),
                    "reason": reason,
                    "response_id": state.get("response_id"),
                }
            )
            return _result(
                "revert_isolation",
                success=True,
                dry_run=False,
                detail=f"isolation reverted ({reason})",
                reverted=True,
                reason=reason,
            )

    def revert_if_due(self, now: float | None = None) -> dict[str, Any] | None:
        state = self._read_state()
        if state is None:
            return None
        current = self.clock() if now is None else float(now)
        if current < float(state.get("revert_at", 0.0)):
            return None
        return self.revert(force=True, now=current, reason="auto")


# ---- command dispatch + client -----------------------------------------------------


def execute_command(
    response: dict[str, Any],
    config: dict[str, Any],
    *,
    enforce: bool = False,
    i_understand: bool = False,
    proc_root: str | Path = DEFAULT_PROC_ROOT,
    kill_fn: Callable[[int, int], Any] | None = None,
    clock_ticks: int | None = None,
    nft_runner: Callable[[list[str], str | None], Any] | None = None,
    isolation_manager: IsolationManager | None = None,
    printer: Callable[[str], None] = print,
) -> dict[str, Any]:
    """Execute one response action with its safety guard. Returns a result dict."""
    action = str(response.get("action") or "")
    params = response.get("params") or {}
    response_id = response.get("response_id")
    if action == "kill_process":
        return safe_kill_process(
            params,
            enforce=enforce,
            proc_root=proc_root,
            clock_ticks=clock_ticks,
            kill_fn=kill_fn,
        )
    if action == "quarantine_file":
        return safe_quarantine_file(
            params,
            enforce=enforce,
            config=config,
            response_id=response_id,
        )
    if action == "isolate_host":
        manager = isolation_manager
        if manager is None:
            manager = IsolationManager(
                config.get("state_dir", "data/responder"),
                nft_runner=nft_runner,
            )
        elif nft_runner is not None:
            manager.nft_runner = nft_runner
        candidate = str(params.get("backend_ip") or "").strip()
        backend_ip = (
            derive_backend_ip({"backend_ip": candidate}) if candidate else derive_backend_ip(config)
        )
        revert_minutes = float(
            params.get("revert_minutes", config.get("isolation_minutes", DEFAULT_REVERT_MINUTES))
        )
        try:
            return manager.apply(
                backend_ip=backend_ip,
                revert_minutes=revert_minutes,
                response_id=response_id,
                enforce=enforce,
                i_understand=i_understand,
                printer=printer,
            )
        except ValueError as exc:
            return _result(
                "isolate_host",
                success=False,
                dry_run=not enforce,
                detail=f"invalid backend IP: {exc}",
                backend_ip=backend_ip,
            )
    return _result(
        action or "unknown",
        success=False,
        dry_run=not enforce,
        detail=f"unknown action: {action!r}",
    )


class AgentClient:
    """HTTP client for command polling and posting execution results."""

    def __init__(
        self,
        backend_url: str,
        host: str,
        *,
        api_key: str | None = None,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not backend_url:
            raise ValueError("backend_url must not be empty")
        key = api_key if api_key is not None else os.environ.get("EDR_API_KEY")
        if not key:
            raise ValueError("EDR_API_KEY is not set and no api_key was given")
        self.backend_url = backend_url.rstrip("/")
        self.host = host
        self.api_key = key
        self._client = httpx.Client(
            base_url=self.backend_url, timeout=timeout, transport=transport
        )

    def poll_commands(self, *, limit: int = 50) -> list[dict[str, Any]]:
        response = self._client.get(
            "/commands",
            params={"host": self.host, "limit": limit},
            headers={"X-API-Key": self.api_key},
        )
        response.raise_for_status()
        data = response.json()
        return list(data.get("commands", [])) if isinstance(data, dict) else list(data)

    def post_result(self, response_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        response = self._client.post(
            f"/responses/{response_id}/result",
            json=payload,
            headers={"X-API-Key": self.api_key},
        )
        response.raise_for_status()
        return response.json()

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "AgentClient":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


def result_status(outcome: dict[str, Any]) -> str:
    if not outcome.get("success"):
        return "failed"
    return "dry_run" if outcome.get("dry_run") else "completed"


def run_once(
    client: AgentClient,
    config: dict[str, Any],
    *,
    enforce: bool = False,
    i_understand: bool = False,
    proc_root: str | Path = DEFAULT_PROC_ROOT,
    kill_fn: Callable[[int, int], Any] | None = None,
    clock_ticks: int | None = None,
    nft_runner: Callable[[list[str], str | None], Any] | None = None,
    isolation_manager: IsolationManager | None = None,
    printer: Callable[[str], None] = print,
) -> list[dict[str, Any]]:
    """Poll commands once, execute each, post results back. Returns per-command info."""
    commands = client.poll_commands()
    manager = isolation_manager or IsolationManager(
        config.get("state_dir", "data/responder"), nft_runner=nft_runner
    )
    outcomes: list[dict[str, Any]] = []
    for command in commands:
        outcome = execute_command(
            command,
            config,
            enforce=enforce,
            i_understand=i_understand,
            proc_root=proc_root,
            kill_fn=kill_fn,
            clock_ticks=clock_ticks,
            nft_runner=nft_runner,
            isolation_manager=manager,
            printer=printer,
        )
        status = result_status(outcome)
        payload = {
            "status": status,
            "result": outcome,
            "detail": outcome.get("detail"),
        }
        posted: dict[str, Any]
        try:
            posted = client.post_result(str(command["response_id"]), payload)
        except httpx.HTTPError as exc:
            posted = {"error": str(exc)}
        outcomes.append(
            {
                "response_id": command.get("response_id"),
                "action": command.get("action"),
                "outcome": outcome,
                "status": status,
                "posted": posted,
            }
        )
    return outcomes


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="mini-edr response agent")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--once", action="store_true", help="poll commands once and exit")
    parser.add_argument("--loop", action="store_true", help="poll continuously")
    parser.add_argument("--interval", type=float, default=5.0, help="poll interval seconds")
    parser.add_argument(
        "--heartbeat-interval",
        type=float,
        default=None,
        help="heartbeat interval seconds (default: config heartbeat_interval)",
    )
    parser.add_argument(
        "--enforce",
        action="store_true",
        help="perform real actions (default is DRY-RUN)",
    )
    parser.add_argument(
        "--i-understand",
        action="store_true",
        help="extra confirmation required for real isolate_host",
    )
    parser.add_argument("--no-heartbeat", action="store_true")
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not args.once and not args.loop:
        args.once = True

    host = str(config["host"])
    backend_url = str(config["backend_url"])
    mode = "ENFORCE" if args.enforce else "DRY-RUN"
    print(f"responder starting in {mode} mode for host {host}", file=sys.stderr)
    if args.enforce and not args.i_understand:
        print(
            "note: isolate_host actions will be refused without --i-understand",
            file=sys.stderr,
        )

    from agent.heartbeat import HeartbeatSender, spool_size_bytes

    try:
        client = AgentClient(backend_url, host)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    heartbeat = None
    if not args.no_heartbeat:
        try:
            heartbeat = HeartbeatSender(backend_url, host)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            client.close()
            return 2

    heartbeat_interval = float(
        args.heartbeat_interval
        if args.heartbeat_interval is not None
        else config.get("heartbeat_interval", 30.0)
    )
    manager = IsolationManager(config.get("state_dir", "data/responder"))
    last_heartbeat = 0.0

    def send_heartbeat(force: bool = False) -> None:
        nonlocal last_heartbeat
        if heartbeat is None:
            return
        now = time.monotonic()
        if not force and now - last_heartbeat < heartbeat_interval:
            return
        last_heartbeat = now
        try:
            heartbeat.send(
                event_rate=0.0,
                spool_size=spool_size_bytes(config["spool_dir"]),
                sensor_stats={},
            )
        except httpx.HTTPError as exc:
            print(f"heartbeat failed: {exc}", file=sys.stderr)

    try:
        while True:
            manager.revert_if_due()
            try:
                outcomes = run_once(
                    client,
                    config,
                    enforce=args.enforce,
                    i_understand=args.i_understand,
                    isolation_manager=manager,
                    printer=lambda line: print(line, flush=True),
                )
                for item in outcomes:
                    print(json.dumps(item, sort_keys=True), flush=True)
            except httpx.HTTPError as exc:
                print(f"poll failed: {exc}", file=sys.stderr)
                if args.once:
                    return 2
            send_heartbeat(force=args.once)
            if args.once:
                return 0
            time.sleep(max(0.1, args.interval))
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    finally:
        client.close()
        if heartbeat is not None:
            heartbeat.close()


if __name__ == "__main__":
    raise SystemExit(main())
