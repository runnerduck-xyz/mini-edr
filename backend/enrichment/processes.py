"""Query-time enrichment: parent/ancestor resolution, lineage, and process trees.

Parents are resolved when queried, not at ingest, because events can arrive out of order
or after a restart/rebuild. A parent candidate is the row with the same host and pid
whose start_time is at most PARENT_START_TOLERANCE_SECONDS after the child's start
(otherwise a program started later that merely reused the pid would be mistaken for the
parent).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent.schema import Event, event_process_key
from backend.enrichment.process_table import PROCESS_COLUMNS, row_to_process
from backend.storage import db

PARENT_START_TOLERANCE_SECONDS = 0.5
MAX_DEPTH = 12


def _iso_to_epoch(ts: str) -> float:
    parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _select_processes_sql(where: str = "") -> str:
    columns = ", ".join(PROCESS_COLUMNS)
    return f"SELECT {columns} FROM processes {where}"


def get_process(process_key: str, db_path: str | Path | None = None) -> dict[str, Any] | None:
    with db.connect_db(db_path) as conn:
        row = conn.execute(_select_processes_sql("WHERE process_key = ?"), (process_key,)).fetchone()
    return row_to_process(row) if row is not None else None


def list_processes(
    host: str | None = None,
    limit: int = 1000,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    clauses = "WHERE host = ?" if host else ""
    params: list[Any] = [host] if host else []
    sql = _select_processes_sql(clauses) + " ORDER BY host, pid, start_time, process_key LIMIT ?"
    params.append(limit)
    with db.connect_db(db_path) as conn:
        return [row_to_process(r) for r in conn.execute(sql, params)]


def list_host_processes(conn: Any, host: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        _select_processes_sql("WHERE host = ?") + " ORDER BY pid, start_time, process_key", (host,)
    )
    return [row_to_process(row) for row in rows]


def _find_parent_in(
    child: dict[str, Any], by_pid: dict[int, list[dict[str, Any]]]
) -> dict[str, Any] | None:
    """Resolve a parent among preloaded same-host process rows."""
    ppid = child.get("ppid")
    if not ppid or ppid <= 0:
        return None
    # psutil reparents an orphaned process to pid 1; that is not its real parent.
    if child.get("source") == "psutil" and ppid == 1:
        return None
    candidates = [
        p
        for p in by_pid.get(int(ppid), [])
        if p["process_key"] != child["process_key"]
        and p["start_time"] <= child["start_time"] + PARENT_START_TOLERANCE_SECONDS
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda p: (p["start_time"], p["last_seen_ts"], p["process_key"]))


def _index_by_pid(rows: list[dict[str, Any]]) -> dict[int, list[dict[str, Any]]]:
    index: dict[int, list[dict[str, Any]]] = {}
    for row in rows:
        index.setdefault(int(row["pid"]), []).append(row)
    return index


def _ancestors_from(
    row: dict[str, Any],
    rows: list[dict[str, Any]],
    *,
    max_depth: int = MAX_DEPTH,
) -> tuple[list[dict[str, Any]], bool]:
    """Return (ancestors root-first, parent_known) with cycle guard and depth cap."""
    by_pid = _index_by_pid(rows)
    direct = _find_parent_in(row, by_pid)
    parent_known = direct is not None
    chain: list[dict[str, Any]] = []
    visited = {row["process_key"]}
    current = row
    while len(chain) < max_depth:
        parent = _find_parent_in(current, by_pid)
        if parent is None or parent["process_key"] in visited:
            break
        chain.append(parent)
        visited.add(parent["process_key"])
        current = parent
    chain.reverse()
    return chain, parent_known


def _display_name(row: dict[str, Any]) -> str:
    exe = row.get("exe")
    name = Path(exe).name if exe else "?"
    return f"{name}({row.get('pid')})"


def _lineage_string(process: dict[str, Any] | None, ancestors: list[dict[str, Any]]) -> str:
    if process is None:
        return ""
    return " > ".join(_display_name(row) for row in [*ancestors, process])


@dataclass
class EnrichedEvent:
    event: Event
    process: dict[str, Any] | None = None
    ancestors: list[dict[str, Any]] = field(default_factory=list)
    lineage: str = ""
    parent_known: bool = False
    depth: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "event": self.event.model_dump(mode="json"),
            "process": self.process,
            "ancestors": self.ancestors,
            "lineage": self.lineage,
            "parent_known": self.parent_known,
            "depth": self.depth,
        }


def resolve_process(
    host: str,
    pid: int,
    ts: str,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Find the process instance owning `pid` at timestamp `ts` (events without key)."""
    epoch = _iso_to_epoch(ts)
    with db.connect_db(db_path) as conn:
        rows = [
            row_to_process(row)
            for row in conn.execute(
                _select_processes_sql("WHERE host = ? AND pid = ?"), (host, pid)
            )
        ]
    candidates = [r for r in rows if r["start_time"] <= epoch + PARENT_START_TOLERANCE_SECONDS]
    if not candidates:
        return None
    return max(candidates, key=lambda r: (r["start_time"], r["process_key"]))


def enrich_row(row: dict[str, Any], event: Event, db_path: str | Path | None = None) -> EnrichedEvent:
    """Enrich an event given the full same-host process list (already loaded)."""
    by_key = {r["process_key"]: r for r in row}
    key = event_process_key(event)
    proc = by_key.get(key) if key else None
    if proc is None:
        pid: int | None = None
        if event.process is not None:
            pid = event.process.pid
        elif event.net is not None:
            pid = event.net.pid
        elif event.file is not None:
            pid = event.file.pid
        if pid is not None:
            epoch = _iso_to_epoch(event.ts)
            candidates = [
                r
                for r in row
                if int(r["pid"]) == pid and r["start_time"] <= epoch + PARENT_START_TOLERANCE_SECONDS
            ]
            if candidates:
                proc = max(candidates, key=lambda r: (r["start_time"], r["process_key"]))
    if proc is None:
        return EnrichedEvent(event=event)
    ancestors, parent_known = _ancestors_from(proc, row)
    return EnrichedEvent(
        event=event,
        process=proc,
        ancestors=ancestors,
        lineage=_lineage_string(proc, ancestors),
        parent_known=parent_known,
        depth=len(ancestors),
    )


def enrich_event(event: Event, db_path: str | Path | None = None) -> EnrichedEvent:
    with db.connect_db(db_path) as conn:
        rows = list_host_processes(conn, event.host)
    return enrich_row(rows, event, db_path)


def lineage_for(process_key: str, db_path: str | Path | None = None) -> dict[str, Any] | None:
    with db.connect_db(db_path) as conn:
        row = conn.execute(
            _select_processes_sql("WHERE process_key = ?"), (process_key,)
        ).fetchone()
        if row is None:
            return None
        target = row_to_process(row)
        host_rows = list_host_processes(conn, target["host"])
    ancestors, parent_known = _ancestors_from(target, host_rows)
    return {
        "process": target,
        "ancestors": ancestors,
        "lineage": _lineage_string(target, ancestors),
        "parent_known": parent_known,
        "depth": len(ancestors),
    }


def tree_for(process_key: str, db_path: str | Path | None = None) -> dict[str, Any] | None:
    """Nested {process, children: [...]} tree rooted at one process instance."""
    with db.connect_db(db_path) as conn:
        target_row = conn.execute(
            _select_processes_sql("WHERE process_key = ?"), (process_key,)
        ).fetchone()
        if target_row is None:
            return None
        target = row_to_process(target_row)
        rows = list_host_processes(conn, target["host"])

    by_pid = _index_by_pid(rows)
    children_by_key: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        parent = _find_parent_in(row, by_pid)
        if parent is not None:
            children_by_key.setdefault(parent["process_key"], []).append(row)

    def build(row: dict[str, Any], seen: set[str], depth: int) -> dict[str, Any]:
        node = row_to_process(row)
        children: list[dict[str, Any]] = []
        if depth < MAX_DEPTH and row["process_key"] not in seen:
            next_seen = seen | {row["process_key"]}
            for child in sorted(
                children_by_key.get(row["process_key"], []),
                key=lambda r: (r["start_time"], r["process_key"]),
            ):
                children.append(build(child, next_seen, depth + 1))
        return {"process": node, "children": children}

    return build(target, set(), 0)
