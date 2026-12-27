"""Feature extraction for the ML layers (shared by training and live detection).

Model A features are computed per process_exec At exec time using training-set rarity
statistics. Model B turns events into per-tree token sequences (exe basename,
NET:<port class>, FILE:<path class>).
"""

from __future__ import annotations

import math
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from agent.schema import Event
from backend.correlation.tree import DEFAULT_STOP_SET, tree_root_for_enriched
from backend.enrichment.process_table import (
    PROCESS_COLUMNS,
    PROCESSES_SCHEMA,
    row_to_process,
    upsert_process_event,
)
from backend.enrichment.processes import EnrichedEvent, enrich_row

EXEC_FEATURE_NAMES = [
    "exe_rarity",
    "pair_rarity",
    "lineage_depth",
    "cmdline_length",
    "cmdline_entropy",
    "arg_count",
    "base64_like_token",
    "exe_dir_class",
    "is_root",
    "hour_sin",
    "hour_cos",
]

_BASE64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")
_SYSTEM_PREFIXES = ("/bin", "/usr/bin", "/usr/sbin", "/sbin", "/lib", "/usr/lib", "/lib64", "/usr/local/bin")
_TMP_PREFIXES = ("/tmp", "/var/tmp", "/dev/shm")
_HOME_PREFIXES = ("/home", "/root")


@dataclass
class FeatureStats:
    """Rarity vocabulary learned from benign training process_exec events."""

    exe_counts: dict[str, int]
    pair_counts: dict[str, int]
    total: int

    @classmethod
    def from_enriched(cls, enriched_events: Sequence[EnrichedEvent]) -> "FeatureStats":
        exe_counts: Counter[str] = Counter()
        pair_counts: Counter[str] = Counter()
        for enriched in enriched_events:
            if enriched.event.type != "process_exec":
                continue
            exe, parent_exe, *_ = _process_view(enriched)
            exe_counts[exe] += 1
            pair_counts[f"{parent_exe or ''}->{exe}"] += 1
        return cls(dict(exe_counts), dict(pair_counts), sum(exe_counts.values()))

    def exe_rarity(self, exe: str) -> float:
        if self.total <= 0:
            return 0.0
        return math.log((self.total + 1) / (self.exe_counts.get(exe, 0) + 1))

    def pair_rarity(self, parent_exe: str | None, exe: str) -> float:
        if self.total <= 0:
            return 0.0
        key = f"{parent_exe or ''}->{exe}"
        return math.log((self.total + 1) / (self.pair_counts.get(key, 0) + 1))

    def to_dict(self) -> dict[str, Any]:
        return {
            "exe_counts": dict(self.exe_counts),
            "pair_counts": dict(self.pair_counts),
            "total": self.total,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FeatureStats":
        return cls(
            dict(data.get("exe_counts", {})),
            dict(data.get("pair_counts", {})),
            int(data.get("total", 0)),
        )


def _first_present(*values: Any) -> Any:
    for value in values:
        if value is not None:
            return value
    return None


def _process_view(enriched: EnrichedEvent) -> tuple[str, str | None, str, str | None, int | None]:
    """(exe, parent_exe, cmdline, user, uid) from the event plus enriched row."""
    event = enriched.event
    proc_event = event.process
    proc_row = enriched.process or {}
    exe = _first_present(
        proc_event.exe if proc_event is not None else None,
        proc_row.get("exe"),
        "",
    )
    cmdline = _first_present(
        proc_event.cmdline if proc_event is not None else None,
        proc_row.get("cmdline"),
        "",
    )
    user = _first_present(
        proc_event.user if proc_event is not None else None,
        proc_row.get("user"),
    )
    uid = proc_event.uid if proc_event is not None else None
    parent_exe = proc_event.parent_exe if proc_event is not None else None
    if parent_exe is None and enriched.ancestors:
        parent_exe = enriched.ancestors[-1].get("exe")
    return str(exe or ""), parent_exe, str(cmdline or ""), user, uid


def cmdline_entropy(cmdline: str) -> float:
    if not cmdline:
        return 0.0
    counts = Counter(cmdline)
    length = len(cmdline)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def has_base64_like_token(cmdline: str) -> float:
    for token in cmdline.split():
        if _BASE64_TOKEN_RE.match(token) and any(c.isdigit() or c.isupper() for c in token):
            return 1.0
    return 0.0


def exe_dir_class(exe: str) -> float:
    """0 system, 1 home, 2 temp/usb, 3 other."""
    if not exe:
        return 3.0
    if exe.startswith(_TMP_PREFIXES):
        return 2.0
    if exe.startswith(_HOME_PREFIXES):
        return 1.0
    if exe.startswith(_SYSTEM_PREFIXES):
        return 0.0
    return 3.0


def _hour_trig(ts: str) -> tuple[float, float]:
    parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    parsed = parsed.astimezone(timezone.utc)
    hour = parsed.hour + parsed.minute / 60.0 + parsed.second / 3600.0
    angle = 2.0 * math.pi * hour / 24.0
    return math.sin(angle), math.cos(angle)


def extract_exec_features(enriched: EnrichedEvent, stats: FeatureStats) -> list[float]:
    """Fixed-order feature vector for one process_exec event."""
    exe, parent_exe, cmdline, user, uid = _process_view(enriched)
    hour_sin, hour_cos = _hour_trig(enriched.event.ts)
    args = cmdline.split()
    is_root = 1.0 if user == "root" or uid == 0 else 0.0
    return [
        stats.exe_rarity(exe),
        stats.pair_rarity(parent_exe, exe),
        float(enriched.depth),
        float(len(cmdline)),
        float(cmdline_entropy(cmdline)),
        float(max(0, len(args) - 1)),
        has_base64_like_token(cmdline),
        exe_dir_class(exe),
        is_root,
        hour_sin,
        hour_cos,
    ]


def extract_exec_feature_dict(enriched: EnrichedEvent, stats: FeatureStats) -> dict[str, float]:
    return dict(zip(EXEC_FEATURE_NAMES, extract_exec_features(enriched, stats)))


def port_class(port: int) -> str:
    if port in (22, 53, 80, 443):
        return str(port)
    if port >= 1024:
        return "high"
    return "low"


def path_class(path: str) -> str:
    lower = path or ""
    if lower.startswith(("/tmp", "/var/tmp", "/dev/shm")):
        return "tmp"
    if "/.ssh/" in lower or lower.endswith("/.ssh") or "authorized_keys" in lower:
        return "ssh"
    if lower.startswith("/etc/cron") or lower.startswith("/var/spool/cron"):
        return "cron"
    if lower.startswith("/etc/systemd"):
        return "systemd"
    if lower in ("/etc/passwd", "/etc/shadow", "/etc/sudoers") or lower.startswith("/etc/sudoers.d"):
        return "etc_auth"
    if lower.startswith("/etc"):
        return "etc"
    if lower.startswith(("/home", "/root")):
        return "home"
    return "other"


def token_for_enriched(enriched: EnrichedEvent) -> str:
    """Model B token for one event."""
    event = enriched.event
    if event.type == "process_exec":
        exe, *_ = _process_view(enriched)
        name = Path(exe).name if exe else ""
        return name or "<unknown>"
    if event.type == "net_connect" and event.net is not None:
        return f"NET:{port_class(event.net.dst_port)}"
    if event.type == "file_change" and event.file is not None:
        return f"FILE:{path_class(event.file.path)}"
    if event.type == "auth":
        return f"AUTH:{'ok' if event.auth and event.auth.success else 'fail'}"
    return "<unknown>"


def token_sequences_by_tree(
    enriched_events: Sequence[EnrichedEvent],
    stop_set: tuple[str, ...] | list[str] = DEFAULT_STOP_SET,
) -> dict[tuple[str, str], list[tuple[str, str]]]:
    """Group (event_id, token) chronologically by (host, tree_root)."""
    groups: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for enriched in sorted(enriched_events, key=lambda item: item.event.ts):
        root = tree_root_for_enriched(enriched, stop_set)
        key = (enriched.event.host, root)
        groups.setdefault(key, []).append(
            (enriched.event.event_id, token_for_enriched(enriched))
        )
    return groups


def enrich_events_in_memory(events: Sequence[Event]) -> list[EnrichedEvent]:
    """Enrich exported/simulated events without touching the backend database.

    Uses the same SQLite process-table upsert and query-time parent resolution as the
    backend so training features match live features exactly.
    """
    ordered = sorted(events, key=lambda event: event.ts)
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(PROCESSES_SCHEMA)
        for event in ordered:
            if event.type == "process_exec":
                upsert_process_event(conn, event)
        rows_by_host: dict[str, list[dict[str, Any]]] = {}
        for row in conn.execute(
            f"SELECT {', '.join(PROCESS_COLUMNS)} FROM processes ORDER BY host, pid, start_time, process_key"
        ):
            process = row_to_process(row)
            rows_by_host.setdefault(process["host"], []).append(process)
    finally:
        conn.close()
    return [
        enrich_row(rows_by_host.get(event.host, []), event)
        for event in ordered
    ]
