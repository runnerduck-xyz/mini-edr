"""Baseline quality report for a collected host/time window (L1.6).

Usage:
    python -m ml.dataset_report --host victim-01 --since A --until B \
        --out data/reports/<id>.md

Reads stored events/signals/heartbeat history from SQLite (read-only) and the
benign activity log (`benign_runs.jsonl`), and writes a Markdown report covering:
duration, events per type per hour (text sparkline), unique/top exes, distinct
(parent_exe, exe) pairs + discovery curve, heartbeat gaps > 2 min, truncation and
unknown-parent rates, benign-time rule/chain/IOC hits (false-positive candidates),
and a verdict with warnings.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agent.config import load_config
from agent.schema import Event
from backend.storage import db

SPARK_CHARS = "▁▂▃▄▅▆▇█"
GAP_THRESHOLD_SECONDS = 120.0
MIN_DURATION_SECONDS = 6 * 3600.0
RECENT_PAIR_SECONDS = 2 * 3600.0
RULE_FIRE_WARNING_THRESHOLD = 20
MAX_SAMPLE_CMDLINES = 3
MAX_CMDLINE_CHARS = 160


def parse_iso(ts: str) -> datetime:
    """Parse an ISO-8601 timestamp into an aware UTC datetime."""
    parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def format_iso(moment: datetime) -> str:
    return (
        moment.astimezone(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def normalize_ts(ts: str) -> str:
    """Fixed-width schema timestamp so SQLite text comparisons are valid."""
    return format_iso(parse_iso(ts))


def format_duration(seconds: float) -> str:
    seconds = max(0.0, float(seconds))
    hours, remainder = divmod(int(round(seconds)), 3600)
    minutes, secs = divmod(remainder, 60)
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def sparkline(values: Sequence[float | int]) -> str:
    """Scale non-negative values to Unicode sparkline bars (relative to the peak)."""
    numbers = [max(0.0, float(value)) for value in values]
    if not numbers:
        return ""
    peak = max(numbers)
    if peak <= 0:
        return SPARK_CHARS[0] * len(numbers)
    top = len(SPARK_CHARS) - 1
    return "".join(
        SPARK_CHARS[int(round((value / peak) * top))] for value in numbers
    )


def heartbeat_gaps(
    timestamps: Sequence[str | datetime],
    since: datetime,
    until: datetime,
    threshold_seconds: float = GAP_THRESHOLD_SECONDS,
) -> list[tuple[datetime, datetime]]:
    """Return intervals > threshold with no heartbeat, including window edges."""
    beats: list[datetime] = []
    for item in timestamps:
        moment = parse_iso(item) if isinstance(item, str) else item.astimezone(timezone.utc)
        if since <= moment <= until:
            beats.append(moment)
    beats.sort()
    points = [since, *beats, until]
    gaps: list[tuple[datetime, datetime]] = []
    for earlier, later in zip(points, points[1:]):
        if (later - earlier).total_seconds() > threshold_seconds:
            gaps.append((earlier, later))
    return gaps


def load_events(
    host: str, since: str, until: str, db_path: str | Path | None = None
) -> list[Event]:
    return db.query_event_models(
        host=host, since=since, until=until, db_path=db_path
    )


def load_signals(
    host: str, since: str, until: str, db_path: str | Path | None = None
) -> list[dict[str, Any]]:
    """Rule/chain/IOC signals in the window (ML signals are not false-positive rules)."""
    from backend.detection.store import SIGNAL_COLUMNS, init_signals_table, row_to_signal

    sql = (
        f"SELECT {', '.join(SIGNAL_COLUMNS)} FROM signals "
        "WHERE host = ? AND ts >= ? AND ts <= ? "
        "AND layer IN ('rule', 'chain', 'ioc') ORDER BY ts ASC, rowid ASC"
    )
    with db.connect_db(db_path) as conn:
        init_signals_table(conn)
        rows = conn.execute(sql, (host, since, until)).fetchall()
    return [row_to_signal(dict(row)) for row in rows]


def load_heartbeat_times(
    host: str, since: str, until: str, db_path: str | Path | None = None
) -> list[str]:
    from backend.api.heartbeat import list_heartbeat_history

    return list_heartbeat_history(
        host=host, since=since, until=until, db_path=db_path
    )


def load_benign_windows(
    path: str | Path | None,
    host: str,
    since: datetime,
    until: datetime,
) -> tuple[list[tuple[datetime, datetime]], bool]:
    """Return (benign windows, used_full_window_fallback)."""
    fallback = [(since, until)]
    if path is None:
        return fallback, True
    log_path = Path(path)
    if not log_path.exists():
        return fallback, True

    starts: dict[str, dict[str, Any]] = {}
    ends: dict[str, datetime] = {}
    with log_path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if not isinstance(record, dict):
                continue
            run_id = record.get("run_id")
            timestamp = record.get("ts")
            kind = record.get("event")
            if not isinstance(run_id, str) or not isinstance(timestamp, str):
                continue
            try:
                moment = parse_iso(timestamp)
            except ValueError:
                continue
            if kind == "start":
                starts[run_id] = record
            elif kind == "end":
                ends[run_id] = moment

    windows: list[tuple[datetime, datetime]] = []
    for run_id, record in starts.items():
        if str(record.get("host", "")) != host:
            continue
        try:
            start = parse_iso(str(record["ts"]))
        except (KeyError, ValueError):
            continue
        end = ends.get(run_id, until)
        clipped_start = max(start, since)
        clipped_end = min(end, until)
        if clipped_end >= clipped_start:
            windows.append((clipped_start, clipped_end))
    if not windows:
        return fallback, True
    windows.sort()
    return windows, False


def _bucket_index(moment: datetime, since: datetime, bucket_count: int) -> int:
    elapsed = (moment - since).total_seconds()
    index = int(elapsed // 3600.0)
    return max(0, min(bucket_count - 1, index))


def _md_cell(value: object) -> str:
    text = str(value).replace("|", "\\|").replace("\n", " ").replace("\r", " ")
    return text.strip()


def _short_cmdline(value: str) -> str:
    cleaned = value.replace("`", "'").replace("|", "\\|").replace("\n", " ").strip()
    if len(cleaned) > MAX_CMDLINE_CHARS:
        cleaned = cleaned[: MAX_CMDLINE_CHARS - 3] + "..."
    return cleaned


def _benign_signal_groups(
    signals: list[dict[str, Any]],
    windows: list[tuple[datetime, datetime]],
    cmdlines_by_event: dict[str, str],
) -> dict[str, dict[str, Any]]:
    groups: dict[str, dict[str, Any]] = {}
    for signal in signals:
        try:
            ts = parse_iso(str(signal["ts"]))
        except (KeyError, ValueError):
            continue
        if not any(start <= ts <= end for start, end in windows):
            continue
        layer = str(signal.get("layer", "unknown"))
        rule_id = str(signal.get("rule_id") or "(no rule id)")
        group = groups.setdefault(
            rule_id, {"layers": [], "rule_id": rule_id, "count": 0, "samples": []}
        )
        if layer not in group["layers"]:
            group["layers"].append(layer)
        group["count"] += 1
        samples: list[str] = group["samples"]
        if len(samples) < MAX_SAMPLE_CMDLINES:
            cmdline = ""
            for evidence_id in signal.get("evidence_event_ids", []):
                candidate = cmdlines_by_event.get(str(evidence_id), "")
                if candidate:
                    cmdline = candidate
                    break
            if not cmdline:
                cmdline = str(signal.get("reason", ""))
            sample = _short_cmdline(cmdline)
            if sample and sample not in samples:
                samples.append(sample)
    return groups


def build_report(
    *,
    host: str,
    since: str,
    until: str,
    db_path: str | Path | None = None,
    benign_log: str | Path | None = None,
) -> str:
    """Build the Markdown baseline quality report for one host/time window."""
    since_dt = parse_iso(since)
    until_dt = parse_iso(until)
    if until_dt < since_dt:
        raise ValueError("--until must not be earlier than --since")
    since_norm = format_iso(since_dt)
    until_norm = format_iso(until_dt)
    duration_seconds = (until_dt - since_dt).total_seconds()
    bucket_count = max(1, math.ceil(duration_seconds / 3600.0)) if duration_seconds > 0 else 1

    events = load_events(host, since_norm, until_norm, db_path)
    process_events = [event for event in events if event.type == "process_exec" and event.process]

    # Events per type per hour buckets anchored at --since.
    type_buckets: dict[str, list[int]] = {}
    for event in events:
        index = _bucket_index(parse_iso(event.ts), since_dt, bucket_count)
        buckets = type_buckets.setdefault(event.type, [0] * bucket_count)
        buckets[index] += 1

    exe_counts = Counter(
        event.process.exe
        for event in process_events
        if event.process is not None and event.process.exe
    )
    top_exes = sorted(exe_counts.items(), key=lambda item: (-item[1], item[0]))[:30]

    # Distinct (parent_exe, exe) pairs and when each was first seen.
    pair_first_seen: dict[tuple[str, str], datetime] = {}
    for event in process_events:
        assert event.process is not None
        pair = (event.process.parent_exe or "<unknown>", event.process.exe or "<unknown>")
        moment = parse_iso(event.ts)
        previous = pair_first_seen.get(pair)
        if previous is None or moment < previous:
            pair_first_seen[pair] = moment
    new_pairs_per_hour = [0] * bucket_count
    for moment in pair_first_seen.values():
        index = _bucket_index(moment, since_dt, bucket_count)
        new_pairs_per_hour[index] += 1
    cumulative_pairs: list[int] = []
    running = 0
    for count in new_pairs_per_hour:
        running += count
        cumulative_pairs.append(running)
    recent_cutoff = until_dt - timedelta(seconds=RECENT_PAIR_SECONDS)
    recent_pairs = sorted(
        (pair, moment)
        for pair, moment in pair_first_seen.items()
        if moment >= recent_cutoff
    )
    recent_pairs.sort(key=lambda item: item[1])

    heartbeat_times = load_heartbeat_times(host, since_norm, until_norm, db_path)
    gaps = heartbeat_gaps(heartbeat_times, since_dt, until_dt, GAP_THRESHOLD_SECONDS)

    truncated_count = sum(
        1 for event in process_events if event.process is not None and event.process.truncated
    )
    unknown_parent_count = sum(
        1
        for event in process_events
        if event.process is not None
        and (
            not event.process.parent_exe
            or (event.source == "psutil" and event.process.ppid == 1)
        )
    )

    if benign_log is None:
        benign_log = load_config()["benign_log_path"]
    benign_windows, fallback_window = load_benign_windows(
        benign_log, host, since_dt, until_dt
    )
    signals = load_signals(host, since_norm, until_norm, db_path)
    cmdlines_by_event = {
        event.event_id: event.process.cmdline
        for event in events
        if event.process is not None and event.process.cmdline
    }
    benign_groups = _benign_signal_groups(signals, benign_windows, cmdlines_by_event)
    ordered_groups = sorted(
        benign_groups.values(), key=lambda group: (-group["count"], group["rule_id"])
    )

    lines: list[str] = []
    lines.append(f"# Baseline quality report: {host}")
    lines.append("")
    lines.append(f"- Window: `{since_norm}` to `{until_norm}`")
    lines.append(f"- Duration: {format_duration(duration_seconds)} ({duration_seconds:.1f} s)")
    lines.append(f"- Events analyzed: {len(events)}")
    if events:
        lines.append(f"- Event span: `{events[0].ts}` to `{events[-1].ts}`")
    else:
        lines.append("- Event span: no events in window")
    lines.append("")

    lines.append("## Events per type per hour")
    lines.append("")
    lines.append(
        f"Hourly buckets start at `{since_norm}` ({bucket_count} bucket(s)); "
        "the sparkline scale is relative to the busiest hour of each type."
    )
    lines.append("")
    if type_buckets:
        lines.append("| type | total | peak/hour | per-hour sparkline |")
        lines.append("|---|---:|---:|---|")
        for event_type in sorted(type_buckets):
            buckets = type_buckets[event_type]
            lines.append(
                f"| {_md_cell(event_type)} | {sum(buckets)} | {max(buckets)} | "
                f"`{sparkline(buckets)}` |"
            )
    else:
        lines.append("No events in window.")
    lines.append("")

    lines.append("## Executables")
    lines.append("")
    lines.append(f"- Unique exe count: {len(exe_counts)}")
    lines.append(f"- Process exec events: {len(process_events)}")
    lines.append("")
    if top_exes:
        lines.append("| rank | exe | count | share |")
        lines.append("|---:|---|---:|---:|")
        total_exes = sum(exe_counts.values())
        for rank, (exe, count) in enumerate(top_exes, start=1):
            share = (100.0 * count / total_exes) if total_exes else 0.0
            lines.append(
                f"| {rank} | `{_md_cell(exe)}` | {count} | {share:.1f}% |"
            )
    else:
        lines.append("No process_exec events with an exe in window.")
    lines.append("")

    lines.append("## Parent/exe pairs and discovery curve")
    lines.append("")
    lines.append(f"- Distinct (parent_exe, exe) pairs: {len(pair_first_seen)}")
    lines.append(
        f"- New pairs per hour: `{sparkline(new_pairs_per_hour)}` "
        f"(peak {max(new_pairs_per_hour) if new_pairs_per_hour else 0}/h; "
        f"hours: {bucket_count})"
    )
    lines.append(
        f"- Cumulative pairs per hour: `{sparkline(cumulative_pairs)}` "
        f"({cumulative_pairs[0] if cumulative_pairs else 0} -> "
        f"{cumulative_pairs[-1] if cumulative_pairs else 0})"
    )
    lines.append(f"- New pairs discovered in the last 2 hours: {len(recent_pairs)}")
    lines.append("")

    lines.append("## Heartbeat gaps > 2 min")
    lines.append("")
    lines.append(f"- Heartbeats recorded in window: {len(heartbeat_times)}")
    lines.append(f"- Gaps longer than {int(GAP_THRESHOLD_SECONDS / 60)} min: {len(gaps)}")
    lines.append("")
    if gaps:
        lines.append("| from | to | duration |")
        lines.append("|---|---|---:|")
        for start, end in gaps[:20]:
            minutes = (end - start).total_seconds() / 60.0
            lines.append(
                f"| {format_iso(start)} | {format_iso(end)} | {minutes:.1f} min |"
            )
        if len(gaps) > 20:
            lines.append(f"\n({len(gaps) - 20} further gap(s) omitted.)")
    else:
        lines.append("No heartbeat gaps longer than 2 minutes.")
    lines.append("")

    lines.append("## Truncation and unknown-parent rates")
    lines.append("")
    total_process = len(process_events)
    truncated_pct = (100.0 * truncated_count / total_process) if total_process else 0.0
    unknown_pct = (100.0 * unknown_parent_count / total_process) if total_process else 0.0
    lines.append(
        f"- Truncated process events: {truncated_count} / {total_process} "
        f"({truncated_pct:.2f}%)"
    )
    lines.append(
        f"- Unknown parent (missing parent_exe, or psutil ppid==1): "
        f"{unknown_parent_count} / {total_process} ({unknown_pct:.2f}%)"
    )
    lines.append("")

    lines.append("## Benign-time rule/chain/IOC hits (false-positive candidates)")
    lines.append("")
    if fallback_window:
        lines.append(
            f"- No benign runs found for `{host}` in `{benign_log}`; "
            "using the full requested window as benign time."
        )
    else:
        lines.append(f"- Benign windows from `{benign_log}`: {len(benign_windows)}")
    lines.append(f"- Rule/chain/IOC signals in benign time: {sum(g['count'] for g in ordered_groups)}")
    lines.append("")
    if ordered_groups:
        lines.append("| layer | rule_id | hits | sample cmdlines (up to 3) |")
        lines.append("|---|---|---:|---|")
        for group in ordered_groups:
            samples = "<br>".join(
                f"`{_short_cmdline(sample)}`" for sample in group["samples"]
            ) or "(no cmdline)"
            layers = ", ".join(group["layers"])
            lines.append(
                f"| {_md_cell(layers)} | {_md_cell(group['rule_id'])} | "
                f"{group['count']} | {samples} |"
            )
    else:
        lines.append("No rule/chain/IOC signals fired during benign time.")
    lines.append("")

    lines.append("## Verdict")
    lines.append("")
    warnings: list[str] = []
    if duration_seconds < MIN_DURATION_SECONDS:
        warnings.append(
            f"less than 6 hours of data ({format_duration(duration_seconds)} < 6h)"
        )
    if recent_pairs:
        examples = ", ".join(
            f"{parent} -> {exe}" for (parent, exe), _ in recent_pairs[:5]
        )
        warnings.append(
            f"new (parent_exe, exe) pair discovered in the last 2 hours: "
            f"{len(recent_pairs)} pair(s) (e.g. {examples})"
        )
    for group in ordered_groups:
        if group["count"] > RULE_FIRE_WARNING_THRESHOLD:
            layers = ", ".join(group["layers"])
            warnings.append(
                f"rule {group['rule_id']} ({layers}) fired {group['count']} "
                f"times in benign time (> {RULE_FIRE_WARNING_THRESHOLD})"
            )
    if warnings:
        lines.append("**Verdict: NEEDS ATTENTION** — resolve the warnings before "
                     "treating this baseline as converged.")
        lines.append("")
        for warning in warnings:
            lines.append(f"- WARNING: {warning}")
    else:
        lines.append(
            "**Verdict: OK** — window >= 6 hours, no new (parent_exe, exe) pair in "
            "the last 2 hours, no rule fired more than 20 times in benign time."
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build a baseline quality report from stored mini-edr events"
    )
    parser.add_argument("--host", required=True)
    parser.add_argument("--since", required=True)
    parser.add_argument("--until", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--db", type=Path, default=None)
    parser.add_argument("--benign-log", type=Path, default=None)
    args = parser.parse_args(argv)

    try:
        report = build_report(
            host=args.host,
            since=args.since,
            until=args.until,
            db_path=args.db,
            benign_log=args.benign_log,
        )
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report, encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
