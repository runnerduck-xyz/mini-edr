"""Responder safety guards with mocked /proc, mocked nftables and HTTP transport."""

from __future__ import annotations

import hashlib
import json
import os
import signal
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent import responder
from agent.responder import (
    AgentClient,
    IsolationManager,
    build_isolate_ruleset,
    derive_backend_ip,
    execute_command,
    parse_process_key,
    read_proc_start_time,
    run_once,
    safe_kill_process,
    safe_quarantine_file,
)

KEY = "test-key"
HEADERS = {"X-API-Key": KEY}

# The quarantine enforce path uses POSIX dir_fd + O_NOFOLLOW moves and chmod 000.
POSIX_RESPONDER = pytest.mark.skipif(
    os.name != "posix",
    reason="quarantine enforce relies on POSIX dir_fd/O_NOFOLLOW and chmod 000",
)


def symlink_or_skip(target: Path | str, link: Path) -> None:
    """Create a symlink; skip the test when the OS refuses (Windows without SeCreateSymbolicLink)."""
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"cannot create symlinks here ({exc})")


def make_proc(
    root: Path,
    pid: int,
    *,
    start_ticks: int,
    btime: int = 1000,
    comm: str = "payload",
    ppid: int = 1,
    exe: str | None = "/usr/bin/payload",
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "stat").write_text(f"cpu 0 0 0 0 0 0 0 0 0 0\nbtime {btime}\n", encoding="utf-8")
    proc_dir = root / str(pid)
    proc_dir.mkdir(parents=True, exist_ok=True)
    # After comm: state, ppid, ..., starttime is the 20th token (field 22 overall).
    after_comm = "S {} 1234 1234 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 {} 0".format(
        ppid, start_ticks
    )
    (proc_dir / "stat").write_text(f"{pid} ({comm}) {after_comm}\n", encoding="utf-8")
    if exe is not None:
        symlink_or_skip(exe, proc_dir / "exe")


# ---- /proc + kill guard ------------------------------------------------------------


def test_read_proc_start_time_uses_btime_and_start_ticks(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    make_proc(proc_root, 1234, start_ticks=5000, btime=1000)

    assert read_proc_start_time(1234, proc_root=proc_root, clock_ticks=100) == 1050.0
    assert read_proc_start_time(9999, proc_root=proc_root, clock_ticks=100) is None


def test_kill_dry_run_checks_start_time_and_calls_nothing(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    make_proc(proc_root, 1234, start_ticks=5000)
    calls: list[tuple[int, int]] = []
    outcome = safe_kill_process(
        {"process_key": "host-a:1234:1050.000", "exe": "/usr/bin/payload"},
        enforce=False,
        proc_root=proc_root,
        clock_ticks=100,
        kill_fn=lambda pid, sig: calls.append((pid, sig)),
    )
    assert outcome["dry_run"] is True and outcome["success"] is True
    assert "would SIGKILL pid 1234" in outcome["detail"]
    assert calls == []


def test_kill_enforce_sends_sigkill_when_start_time_matches(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    make_proc(proc_root, 1234, start_ticks=5000)
    calls: list[tuple[int, int]] = []
    outcome = safe_kill_process(
        {"process_key": "host-a:1234:1050.000", "exe": "/usr/bin/payload"},
        enforce=True,
        proc_root=proc_root,
        clock_ticks=100,
        kill_fn=lambda pid, sig: calls.append((pid, sig)),
    )
    assert outcome["success"] is True and outcome["dry_run"] is False
    assert calls == [(1234, signal.SIGKILL)]


def test_kill_refuses_pid_reuse_start_time_mismatch(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    make_proc(proc_root, 1234, start_ticks=6000)
    calls: list[tuple[int, int]] = []
    outcome = safe_kill_process(
        {"process_key": "host-a:1234:1050.000", "exe": "/usr/bin/payload"},
        enforce=True,
        proc_root=proc_root,
        clock_ticks=100,
        kill_fn=lambda pid, sig: calls.append((pid, sig)),
    )
    assert outcome["success"] is False
    assert "start time mismatch" in outcome["detail"]
    assert calls == []


def test_kill_refuses_missing_proc_or_bad_key(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    (proc_root / "stat").write_text("btime 1000\n", encoding="utf-8")
    missing = safe_kill_process(
        {"process_key": "host-a:1234:1050.000", "exe": "/usr/bin/payload"},
        enforce=True,
        proc_root=proc_root,
        clock_ticks=100,
        kill_fn=lambda *_: pytest.fail("kill must not run"),
    )
    assert missing["success"] is False and "cannot read start time" in missing["detail"]
    bad = safe_kill_process(
        {"process_key": "nope", "exe": "/usr/bin/payload"}, enforce=True, proc_root=proc_root
    )
    assert bad["success"] is False and "missing/invalid" in bad["detail"]
    assert parse_process_key("host-a:12:100.25") == ("host-a", 12, 100.25)
    assert parse_process_key("bad") is None


def test_kill_handles_process_gone_and_permission(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    make_proc(proc_root, 1234, start_ticks=5000)
    params = {"process_key": "host-a:1234:1050.000", "exe": "/usr/bin/payload"}

    def gone(pid: int, sig: int) -> None:
        raise ProcessLookupError

    def denied(pid: int, sig: int) -> None:
        raise PermissionError("nope")

    assert safe_kill_process(params, enforce=True, proc_root=proc_root, clock_ticks=100, kill_fn=denied)["success"] is False
    gone_outcome = safe_kill_process(params, enforce=True, proc_root=proc_root, clock_ticks=100, kill_fn=gone)
    assert gone_outcome["success"] is False and "exited before SIGKILL" in gone_outcome["detail"]


def test_kill_refuses_pid_1_self_ancestors_kernel_thread_and_exe_mismatch(
    tmp_path: Path,
) -> None:
    proc_root = tmp_path / "proc"
    make_proc(proc_root, 1, start_ticks=100, exe="/sbin/init")
    make_proc(proc_root, 1234, start_ticks=5000, exe="/usr/bin/payload")
    make_proc(proc_root, 777, start_ticks=5000, exe=None)
    make_proc(proc_root, 888, start_ticks=5000, exe="/bin/true")
    self_pid = os.getpid()
    parent_pid = 4321
    make_proc(proc_root, self_pid, start_ticks=5000, ppid=parent_pid, exe="/usr/bin/python")
    make_proc(proc_root, parent_pid, start_ticks=100, ppid=1, exe="/usr/bin/bash")
    calls: list[tuple[int, int]] = []
    common = {
        "enforce": True,
        "proc_root": proc_root,
        "clock_ticks": 100,
        "kill_fn": lambda pid, sig: calls.append((pid, sig)),
    }

    pid1 = safe_kill_process(
        {"process_key": "host-a:1:101.000", "exe": "/sbin/init"}, **common
    )
    assert pid1["success"] is False and "pid 1" in pid1["detail"]

    self_kill = safe_kill_process(
        {"process_key": f"host-a:{self_pid}:1050.000", "exe": "/usr/bin/python"}, **common
    )
    assert self_kill["success"] is False and "agent itself" in self_kill["detail"]
    ancestor = safe_kill_process(
        {"process_key": f"host-a:{parent_pid}:101.000", "exe": "/usr/bin/bash"}, **common
    )
    assert ancestor["success"] is False and "agent itself" in ancestor["detail"]

    kernel = safe_kill_process(
        {"process_key": "host-a:777:1050.000", "exe": "/usr/bin/payload"}, **common
    )
    assert kernel["success"] is False and "kernel thread" in kernel["detail"]

    mismatch = safe_kill_process(
        {"process_key": "host-a:888:1050.000", "exe": "/usr/bin/payload"}, **common
    )
    assert mismatch["success"] is False and "exe mismatch" in mismatch["detail"]

    missing_exe = safe_kill_process(
        {"process_key": "host-a:1234:1050.000"}, **common
    )
    assert missing_exe["success"] is False and "missing expected exe" in missing_exe["detail"]
    assert calls == []


# ---- quarantine guard --------------------------------------------------------------


def make_payload(directory: Path, data: bytes = b"malware") -> tuple[Path, str]:
    path = directory / "payload.bin"
    path.write_bytes(data)
    return path, hashlib.sha256(data).hexdigest()


def test_quarantine_dry_run_reports_plan_and_touches_nothing(tmp_path: Path) -> None:
    tmp_dir = tmp_path / "tmp"
    tmp_dir.mkdir()
    source, sha = make_payload(tmp_dir)
    cfg = {"tmp_dirs": [str(tmp_dir)], "quarantine_dir": str(tmp_path / "quarantine")}

    outcome = safe_quarantine_file(
        {"path": str(source), "sha256": sha}, enforce=False, config=cfg, response_id="resp1"
    )

    assert outcome["success"] is True and outcome["dry_run"] is True
    assert outcome["original_path"] == str(source)
    assert outcome["quarantine_path"].endswith("resp1_payload.bin")
    assert source.exists()


@POSIX_RESPONDER
def test_quarantine_enforce_moves_chmods_and_records(tmp_path: Path) -> None:
    tmp_dir = tmp_path / "tmp"
    tmp_dir.mkdir()
    source, sha = make_payload(tmp_dir)
    qdir = tmp_path / "quarantine"
    cfg = {"tmp_dirs": [str(tmp_dir)], "quarantine_dir": str(qdir)}

    outcome = safe_quarantine_file(
        {"path": str(source), "sha256": sha}, enforce=True, config=cfg, response_id="resp1"
    )

    assert outcome["success"] is True and outcome["dry_run"] is False
    assert not source.exists()
    destination = Path(outcome["quarantine_path"])
    assert destination.exists()
    assert destination.stat().st_mode & 0o777 == 0
    record = json.loads((qdir / "quarantine_log.jsonl").read_text().splitlines()[0])
    assert record["original_path"] == str(source)
    assert record["sha256"] == sha
    assert record["time"] and record["response_id"] == "resp1"


def test_quarantine_guards(tmp_path: Path) -> None:
    tmp_dir = tmp_path / "tmp"
    tmp_dir.mkdir()
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"x")
    outside_sha = hashlib.sha256(b"x").hexdigest()
    source, sha = make_payload(tmp_dir)
    cfg = {"tmp_dirs": [str(tmp_dir)], "quarantine_dir": str(tmp_path / "quarantine")}

    mismatched = safe_quarantine_file({"path": str(source), "sha256": "0" * 64}, enforce=True, config=cfg)
    assert mismatched["success"] is False and "sha256 mismatch" in mismatched["detail"]
    assert source.exists()

    escaped = safe_quarantine_file({"path": str(outside), "sha256": outside_sha}, enforce=True, config=cfg)
    assert escaped["success"] is False and "outside tmp_dirs" in escaped["detail"]
    assert outside.exists()

    # Path traversal resolving outside allowed dirs is refused too.
    traversal = safe_quarantine_file(
        {"path": str(tmp_dir / ".." / "outside.bin"), "sha256": outside_sha},
        enforce=True,
        config=cfg,
    )
    assert traversal["success"] is False and "outside tmp_dirs" in traversal["detail"]
    assert outside.exists()

    missing = safe_quarantine_file({"path": str(tmp_dir / "nope"), "sha256": sha}, enforce=False, config=cfg)
    assert missing["success"] is False
    assert safe_quarantine_file({}, enforce=False, config=cfg)["success"] is False


def test_quarantine_guards_refuse_symlink_paths(tmp_path: Path) -> None:
    tmp_dir = tmp_path / "tmp"
    tmp_dir.mkdir()
    source, sha = make_payload(tmp_dir)
    cfg = {"tmp_dirs": [str(tmp_dir)], "quarantine_dir": str(tmp_path / "quarantine")}

    link = tmp_dir / "link.bin"
    symlink_or_skip(source, link)
    symlink = safe_quarantine_file({"path": str(link), "sha256": sha}, enforce=True, config=cfg)
    assert symlink["success"] is False and "symlink" in symlink["detail"]

    # Parent-directory symlink escaping tmp_dirs must be refused.
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    outside_file = outside_dir / "evil.bin"
    outside_file.write_bytes(b"evil")
    outside_file_sha = hashlib.sha256(b"evil").hexdigest()
    symlink_or_skip(outside_dir, tmp_dir / "linkdir")
    parent_escape = safe_quarantine_file(
        {"path": str(tmp_dir / "linkdir" / "evil.bin"), "sha256": outside_file_sha},
        enforce=True,
        config=cfg,
    )
    assert parent_escape["success"] is False and "symlink component" in parent_escape["detail"]
    assert outside_file.exists()


@POSIX_RESPONDER
def test_quarantine_failure_rolls_back_move(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tmp_dir = tmp_path / "tmp"
    tmp_dir.mkdir()
    source, sha = make_payload(tmp_dir)
    cfg = {"tmp_dirs": [str(tmp_dir)], "quarantine_dir": str(tmp_path / "quarantine")}
    monkeypatch.setattr(os, "chmod", lambda *_: (_ for _ in ()).throw(OSError("no chmod")))

    outcome = safe_quarantine_file({"path": str(source), "sha256": sha}, enforce=True, config=cfg)

    assert outcome["success"] is False and "quarantine failed" in outcome["detail"]
    assert source.exists()


# ---- isolation / nftables ----------------------------------------------------------


class FakeNft:
    def __init__(self, fail: bool = False) -> None:
        self.calls: list[tuple[list[str], str | None]] = []
        self.fail = fail

    def __call__(self, args: list[str], ruleset: str | None = None) -> None:
        self.calls.append((args, ruleset))
        if self.fail:
            raise RuntimeError("nft failed")


class FakeTimer:
    def __init__(self, delay: float, callback: Any) -> None:
        self.delay = delay
        self.callback = callback
        self.started = False

    def start(self) -> None:
        self.started = True


def test_isolate_ruleset_allows_only_loopback_and_backend() -> None:
    text = build_isolate_ruleset("10.0.0.5")
    assert "policy drop" in text
    assert 'iif "lo" accept' in text
    assert "ip saddr 10.0.0.5 accept" in text
    assert "ip daddr 10.0.0.5 accept" in text
    assert "127.0.0.0/8" in text
    assert "ct state" not in text


def test_derive_backend_ip_prefers_config_explicit() -> None:
    assert derive_backend_ip({"backend_ip": "192.168.1.2"}) == "192.168.1.2"
    assert derive_backend_ip({"backend_url": "http://10.0.0.5:8000"}) == "10.0.0.5"


def test_isolate_dry_run_prints_exact_commands_without_nft(tmp_path: Path) -> None:
    nft = FakeNft()
    manager = IsolationManager(tmp_path / "state", nft_runner=nft)
    printed: list[str] = []
    outcome = manager.apply(
        backend_ip="10.0.0.5", revert_minutes=10, enforce=False, printer=printed.append
    )
    assert outcome["dry_run"] is True and outcome["success"] is True
    assert outcome["commands"] == responder.nft_commands("10.0.0.5")
    assert printed == outcome["commands"]
    assert "nft -f -" in printed[0] and "10.0.0.5" in printed[0]
    assert nft.calls == []
    assert not manager.state_file.exists()


def test_isolate_enforce_requires_i_understand(tmp_path: Path) -> None:
    nft = FakeNft()
    manager = IsolationManager(tmp_path / "state", nft_runner=nft)
    outcome = manager.apply(
        backend_ip="10.0.0.5", enforce=True, i_understand=False
    )
    assert outcome["success"] is False and "--i-understand" in outcome["detail"]
    assert nft.calls == []
    assert not manager.state_file.exists()


def test_isolate_enforce_applies_ruleset_and_schedules_revert(tmp_path: Path) -> None:
    nft = FakeNft()
    timers: list[FakeTimer] = []

    def timer_factory(delay: float, callback: Any) -> FakeTimer:
        timer = FakeTimer(delay, callback)
        timers.append(timer)
        return timer

    now = [1000.0]
    manager = IsolationManager(
        tmp_path / "state",
        nft_runner=nft,
        clock=lambda: now[0],
        timer_factory=timer_factory,
    )
    outcome = manager.apply(
        backend_ip="10.0.0.5",
        revert_minutes=10,
        response_id="resp1",
        enforce=True,
        i_understand=True,
    )
    assert outcome["success"] is True and outcome["dry_run"] is False
    assert nft.calls[0][0] == ["nft", "-f", "-"]
    assert "policy drop" in (nft.calls[0][1] or "")
    assert len(timers) == 1 and timers[0].delay == 600.0 and timers[0].started
    state = json.loads(manager.state_file.read_text())
    assert state["revert_at"] == 1600.0 and state["response_id"] == "resp1"

    # Not due yet, then auto-revert at the deadline.
    assert manager.revert_if_due() is None
    now[0] = 1601.0
    reverted = manager.revert_if_due()
    assert reverted is not None and reverted["reverted"] is True
    assert nft.calls[1] == (["nft", "delete", "table", "inet", "edr_isolate"], None)
    assert not manager.state_file.exists()
    log_lines = [json.loads(line) for line in manager.log_file.read_text().splitlines()]
    assert {line["event"] for line in log_lines} == {"isolate_apply", "isolate_revert"}


def test_isolate_apply_failure_is_reported_and_not_persisted(tmp_path: Path) -> None:
    nft = FakeNft(fail=True)
    manager = IsolationManager(tmp_path / "state", nft_runner=nft)
    outcome = manager.apply(backend_ip="10.0.0.5", enforce=True, i_understand=True)
    assert outcome["success"] is False and "nftables apply failed" in outcome["detail"]
    assert not manager.state_file.exists()


def test_isolate_revert_failure_keeps_state(tmp_path: Path) -> None:
    calls = [0]

    def runner(args: list[str], ruleset: str | None = None) -> None:
        calls[0] += 1
        if calls[0] > 1:
            raise RuntimeError("delete failed")

    manager = IsolationManager(
        tmp_path / "state", nft_runner=runner, timer_factory=lambda d, c: FakeTimer(d, c)
    )
    assert manager.apply(backend_ip="10.0.0.5", enforce=True, i_understand=True)["success"]
    outcome = manager.revert(force=True)
    assert outcome["success"] is False and outcome["reverted"] is False
    assert manager.state_file.exists()


def test_execute_command_dispatch_and_unknown(tmp_path: Path) -> None:
    cfg = {"state_dir": str(tmp_path / "state")}
    assert execute_command({"action": "nope"}, cfg, printer=lambda _: None)["success"] is False
    printed: list[str] = []
    out = execute_command(
        {
            "action": "isolate_host",
            "params": {"backend_ip": "10.0.0.5", "revert_minutes": 5},
        },
        cfg,
        printer=printed.append,
    )
    assert out["dry_run"] is True and printed == responder.nft_commands("10.0.0.5")
    bad = execute_command(
        {"action": "isolate_host", "params": {"backend_ip": "not-an-ip"}}, cfg, printer=lambda _: None
    )
    assert bad["success"] is False and "invalid backend IP" in bad["detail"]


# ---- HTTP client + run_once --------------------------------------------------------


def test_agent_client_polls_and_posts_results_with_api_key() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/commands":
            return httpx.Response(
                200,
                json={
                    "host": "host-a",
                    "count": 1,
                    "commands": [
                        {
                            "response_id": "r1",
                            "action": "kill_process",
                            "params": {"process_key": "host-a:1:1.000"},
                        }
                    ],
                },
            )
        if request.url.path == "/responses/r1/result":
            return httpx.Response(200, json={"response_id": "r1", "status": "dry_run"})
        return httpx.Response(404)

    client = AgentClient(
        "http://backend", "host-a", api_key=KEY, transport=httpx.MockTransport(handler)
    )
    commands = client.poll_commands()
    assert commands[0]["response_id"] == "r1"
    assert seen[0].headers["X-API-Key"] == KEY
    assert seen[0].url.params["host"] == "host-a"
    posted = client.post_result("r1", {"status": "dry_run", "result": {"success": True}})
    assert posted["status"] == "dry_run"
    assert seen[1].headers["X-API-Key"] == KEY


def test_run_once_executes_dry_run_and_posts_result(tmp_path: Path) -> None:
    proc_root = tmp_path / "proc"
    make_proc(proc_root, 1234, start_ticks=5000)
    endpoints: list[tuple[str, str, dict[str, Any]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content or b"{}")
        endpoints.append((request.method, request.url.path, payload))
        if request.url.path == "/commands":
            return httpx.Response(
                200,
                json={
                    "commands": [
                        {
                            "response_id": "r1",
                            "action": "kill_process",
                            "params": {
                                "process_key": "host-a:1234:1050.000",
                                "exe": "/usr/bin/payload",
                            },
                        }
                    ]
                },
            )
        return httpx.Response(200, json={"ok": True})

    client = AgentClient(
        "http://backend", "host-a", api_key=KEY, transport=httpx.MockTransport(handler)
    )
    cfg = {"state_dir": str(tmp_path / "state")}
    outcomes = run_once(
        client,
        cfg,
        enforce=False,
        proc_root=proc_root,
        clock_ticks=100,
        printer=lambda _: None,
    )
    assert len(outcomes) == 1
    assert outcomes[0]["status"] == "dry_run"
    assert outcomes[0]["status"] != "completed"
    assert outcomes[0]["outcome"]["success"] is True
    assert outcomes[0]["outcome"]["dry_run"] is True
    post_path, post_payload = endpoints[1][1], endpoints[1][2]
    assert post_path == "/responses/r1/result"
    assert post_payload["status"] == "dry_run"
    assert post_payload["result"]["action"] == "kill_process"
