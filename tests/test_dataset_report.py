"""Tests for the L1.6 baseline quality report (`ml.dataset_report`)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from agent.schema import Event, event_process_key
from backend.api.heartbeat import init_heartbeats_table
from backend.detection.base import make_signal
from backend.detection.store import insert_signals
from backend.storage import db
from eval.simulator import generate_labeled_events
from ml import dataset_report as report

REPO_ROOT = Path(__file__).resolve().parents[1]
HOST = "synthetic-host"


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _fmt(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _seed_events(db_path: Path, n_sessions: int = 2) -> list[Event]:
    items = generate_labeled_events(seed=1, n_benign_sessions=n_sessions, n_attack_sessions=0)
    events = [item.event for item in items]
    inserted, duplicates = db.insert_events(events, db_path=db_path)
    assert inserted == len(events) and duplicates == 0
    return events


def _write_benign_log(
    path: Path, host: str, start: datetime, end: datetime
) -> None:
    records = [
        {
            "event": "start",
            "run_id": "run-1",
            "profile": "developer",
            "host": host,
            "ts": _fmt(start),
        },
        {
            "event": "end",
            "run_id": "run-1",
            "profile": "developer",
            "host": host,
            "ts": _fmt(end),
        },
    ]
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")


def _add_heartbeats(db_path: Path, host: str, stamps: list[str]) -> None:
    with db.connect_db(db_path) as conn:
        init_heartbeats_table(conn)
        for stamp in stamps:
            conn.execute(
                "INSERT INTO heartbeat_history (host, ts) VALUES (?, ?)", (host, stamp)
            )


def test_sparkline_and_duration_helpers() -> None:
    assert report.sparkline([]) == ""
    assert report.sparkline([0, 0, 0]) == "▁▁▁"
    assert report.sparkline([0, 1, 2]) == "▁▅█"
    assert report.sparkline([10]) == "█"
    assert report.format_duration(0) == "0s"
    assert report.format_duration(90) == "1m 30s"
    assert report.format_duration(3660) == "1h 1m"


def test_heartbeat_gaps_detects_middle_and_edge_gaps() -> None:
    start = _parse("2026-01-05T09:00:00.000Z")
    end = start + timedelta(seconds=400)
    beats = [
        _fmt(start + timedelta(seconds=30)),
        _fmt(start + timedelta(seconds=60)),
        _fmt(start + timedelta(seconds=300)),
    ]
    gaps = report.heartbeat_gaps(beats, start, end, threshold_seconds=120)
    assert [(round((b - a).total_seconds()), a, b) for a, b in gaps] == [
        (240, start + timedelta(seconds=60), start + timedelta(seconds=300))
    ]
    no_beats = report.heartbeat_gaps([], start, end)
    assert len(no_beats) == 1 and no_beats[0][0] == start and no_beats[0][1] == end
    # Beats outside the window are ignored.
    outside = report.heartbeat_gaps(
        [_fmt(start - timedelta(seconds=10)), _fmt(start + timedelta(seconds=60))],
        start,
        end,
    )
    assert len(outside) == 1  # initial 60s gap is below 120s; tail gap is 340s


def test_load_benign_windows_parses_pairs_and_falls_back(tmp_path: Path) -> None:
    since = _parse("2026-01-05T09:00:00.000Z")
    until = since + timedelta(hours=2)
    log = tmp_path / "benign_runs.jsonl"
    start = since + timedelta(minutes=10)
    end = since + timedelta(minutes=40)
    _write_benign_log(log, HOST, start, end)

    windows, fallback = report.load_benign_windows(log, HOST, since, until)
    assert fallback is False
    assert windows == [(start, end)]

    other_host, other_fallback = report.load_benign_windows(log, "other-host", since, until)
    assert other_fallback is True
    assert other_host == [(since, until)]

    missing, missing_fallback = report.load_benign_windows(
        tmp_path / "missing.jsonl", HOST, since, until
    )
    assert missing_fallback is True and missing == [(since, until)]

    # Corrupt lines are skipped; an unmatched start runs to the window end.
    log.write_text(
        "not json\n"
        + json.dumps({"event": "start", "run_id": "r2", "host": HOST, "ts": _fmt(start)})
        + "\n",
        encoding="utf-8",
    )
    open_windows, open_fallback = report.load_benign_windows(log, HOST, since, until)
    assert open_fallback is False
    assert open_windows == [(start, until)]


def test_build_report_on_simulator_data_with_benign_rule_hits(db_path: Path) -> None:
    events = _seed_events(db_path, n_sessions=2)
    process_events = [e for e in events if e.type == "process_exec" and e.process]
    first = _parse(min(e.ts for e in events))
    last = _parse(max(e.ts for e in events))

    # Add one truncated/unknown-parent event and one psutil ppid==1 event.
    base_ts = _fmt(first + timedelta(seconds=5))
    extra = [
        Event(
            schema_version="1.3",
            event_id=str(uuid.uuid4()),
            host=HOST,
            ts=base_ts,
            type="process_exec",
            source="auditd",
            process={
                "pid": 4242,
                "ppid": 100,
                "start_time": 1.0,
                "exe": "/usr/bin/truncated-tool",
                "cmdline": "truncated-tool --flag",
                "user": "root",
                "uid": 0,
                "parent_exe": None,
                "truncated": True,
            },
        ),
        Event(
            schema_version="1.3",
            event_id=str(uuid.uuid4()),
            host=HOST,
            ts=base_ts,
            type="process_exec",
            source="psutil",
            process={
                "pid": 4243,
                "ppid": 1,
                "start_time": 2.0,
                "exe": "/usr/bin/orphan-tool",
                "cmdline": "orphan-tool",
                "user": "root",
                "uid": 0,
                "parent_exe": "/sbin/init",
            },
        ),
    ]
    db.insert_events(extra, db_path=db_path)
    all_events = [*events, *extra]
    since = min(e.ts for e in all_events)
    until = _fmt(last + timedelta(minutes=20))  # short window + recent pairs

    # Benign windows covering everything, with signals inside the windows.
    benign_log = db_path.parent / "benign_runs.jsonl"
    _write_benign_log(benign_log, HOST, first - timedelta(seconds=1), last + timedelta(seconds=1))

    signals = []
    for i in range(21):
        evidence = process_events[i % min(4, len(process_events))]
        signals.append(
            make_signal(
                layer="rule",
                rule_id="R-ALPHA",
                host=HOST,
                ts=_fmt(first + timedelta(seconds=10 + i * 5)),
                process_key=event_process_key(evidence) or "synthetic-host:1:1.000",
                score=0.9,
                technique_id="T1059",
                reason="alpha rule",
                evidence_event_ids=[evidence.event_id],
            )
        )
    for i in range(2):
        evidence = process_events[0]
        signals.append(
            make_signal(
                layer="chain",
                rule_id="C-BETA",
                host=HOST,
                ts=_fmt(first + timedelta(seconds=20 + i)),
                process_key=event_process_key(evidence) or "synthetic-host:1:1.000",
                score=0.95,
                technique_id="T1059",
                reason="chain beta",
                evidence_event_ids=[evidence.event_id],
            )
        )
    inserted = insert_signals(signals, db_path=db_path)
    assert len(inserted) == len(signals)

    # Heartbeats: one at each edge and one in the middle -> 2 gaps > 2 min.
    _add_heartbeats(
        db_path,
        HOST,
        [
            _fmt(first),
            _fmt(first + timedelta(minutes=10)),
            _fmt(last + timedelta(minutes=20)),
        ],
    )

    text = report.build_report(
        host=HOST,
        since=since,
        until=until,
        db_path=db_path,
        benign_log=benign_log,
    )
    assert f"# Baseline quality report: {HOST}" in text
    assert f"- Events analyzed: {len(all_events)}" in text
    assert "- Duration:" in text
    assert "## Events per type per hour" in text
    assert "| process_exec |" in text and "`" in text
    assert "Unique exe count:" in text
    assert "| rank | exe | count | share |" in text
    assert "/usr/sbin/sshd" in text
    assert "## Parent/exe pairs and discovery curve" in text
    assert "Distinct (parent_exe, exe) pairs:" in text
    assert "New pairs per hour:" in text
    assert "Cumulative pairs per hour:" in text
    assert "New pairs discovered in the last 2 hours:" in text
    assert "- Heartbeats recorded in window: 3" in text
    assert "- Gaps longer than 2 min: 2" in text
    assert "10.0 min" in text
    assert "Truncated process events: 1 /" in text
    assert "Unknown parent (missing parent_exe, or psutil ppid==1): 2 /" in text
    assert f"Benign windows from `{benign_log}`: 1" in text
    assert "Rule/chain/IOC signals in benign time: 23" in text
    assert "| rule | R-ALPHA | 21 |" in text
    assert "| chain | C-BETA | 2 |" in text
    # At most 3 sample cmdlines per rule, separated by <br>.
    alpha_line = next(line for line in text.splitlines() if "| rule | R-ALPHA |" in line)
    assert alpha_line.count("<br>") <= 2
    assert "**Verdict: NEEDS ATTENTION**" in text
    assert "less than 6 hours of data" in text
    assert "new (parent_exe, exe) pair discovered in the last 2 hours" in text
    assert "rule R-ALPHA (rule) fired 21 times in benign time (> 20)" in text


def test_build_report_ok_verdict_and_fallback_benign_window(db_path: Path) -> None:
    events = _seed_events(db_path, n_sessions=2)
    process_events = [e for e in events if e.type == "process_exec" and e.process]
    first = min(e.ts for e in events)
    last = _parse(max(e.ts for e in events))
    until_dt = last + timedelta(hours=7)  # > 6h, no pair discovered in last 2h

    # Signals outside benign windows / fallback: without a benign log everything
    # counts, so add a couple just to prove grouping in fallback mode.
    sample_event = process_events[0]
    sig = make_signal(
        layer="rule",
        rule_id="R-ONE",
        host=HOST,
        ts=first,
        process_key=event_process_key(sample_event) or "synthetic-host:1:1.000",
        score=0.8,
        technique_id="T1059",
        reason="single hit",
        evidence_event_ids=[sample_event.event_id],
    )
    insert_signals([sig], db_path=db_path)

    missing_log = db_path.parent / "no-benign.jsonl"
    text = report.build_report(
        host=HOST,
        since=first,
        until=_fmt(until_dt),
        db_path=db_path,
        benign_log=missing_log,
    )
    assert "No benign runs found for `synthetic-host`" in text
    assert "using the full requested window as benign time." in text
    assert "| rule | R-ONE | 1 |" in text
    assert "**Verdict: OK**" in text
    assert "WARNING:" not in text


def test_build_report_rejects_reversed_window(db_path: Path) -> None:
    with pytest.raises(ValueError, match="--until"):
        report.build_report(
            host=HOST,
            since="2026-01-05T10:00:00.000Z",
            until="2026-01-05T09:00:00.000Z",
            db_path=db_path,
        )


def test_dataset_report_cli_writes_markdown_and_validates_input(db_path: Path) -> None:
    events = _seed_events(db_path, n_sessions=1)
    first = min(e.ts for e in events)
    until = _fmt(_parse(max(e.ts for e in events)) + timedelta(hours=7))
    benign_log = db_path.parent / "benign_runs.jsonl"
    _write_benign_log(benign_log, HOST, _parse(first) - timedelta(seconds=1), _parse(until))
    out = db_path.parent / "reports" / "baseline.md"
    env = {**os.environ, "EDR_DB_PATH": str(db_path)}
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "ml.dataset_report",
            "--host",
            HOST,
            "--since",
            first,
            "--until",
            until,
            "--out",
            str(out),
            "--db",
            str(db_path),
            "--benign-log",
            str(benign_log),
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert f"wrote {out}" in result.stdout
    content = out.read_text(encoding="utf-8")
    assert content.startswith(f"# Baseline quality report: {HOST}")
    assert "**Verdict: OK**" in content

    bad = subprocess.run(
        [
            sys.executable,
            "-m",
            "ml.dataset_report",
            "--host",
            HOST,
            "--since",
            "2026-01-05T10:00:00.000Z",
            "--until",
            "2026-01-05T09:00:00.000Z",
            "--out",
            str(out),
            "--db",
            str(db_path),
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode == 2
    assert "error:" in bad.stderr
