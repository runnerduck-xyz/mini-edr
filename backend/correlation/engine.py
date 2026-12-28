"""Signal correlation: group signals by (host, tree root) into incidents.

Rules (BUILD_PLAN S7):
- 5-minute sliding window per (host, tree root)
- noisy-OR risk of score * layer weight (ioc 1.0, chain 1.0, rule 0.9, ml 0.6)
- raise when risk >= 0.7 OR >= 2 distinct layers
- a lone ML signal never raises an incident unless explicitly enabled in config
- update the same incident as signals arrive; never duplicate
- states: open -> contained -> closed (closed after 10 idle minutes)
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from backend.detection.base import Signal
from backend.detection.store import init_signals_table, signal_from_row
from backend.storage import db

WINDOW_SECONDS = 300
IDLE_CLOSE_SECONDS = 600
RISK_THRESHOLD = 0.7
ML_LONE_MIN_SCORE = 0.9
LAYER_WEIGHTS = {"ioc": 1.0, "chain": 1.0, "rule": 0.9, "ml": 0.6}

from backend.correlation.store import (  # noqa: E402
    get_incident_row,
    init_incidents_table,
    row_to_incident,
    write_incident,
)


def iso_to_epoch(ts: str) -> float:
    parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def epoch_to_iso(epoch: float) -> str:
    return (
        datetime.fromtimestamp(epoch, tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def noisy_or(signals: Sequence[Signal | dict[str, Any]]) -> float:
    """1 - product(1 - score * layer_weight), capped at 1.0."""
    miss = 1.0
    for signal in signals:
        layer = signal["layer"] if isinstance(signal, dict) else signal.layer
        score = float(signal["score"] if isinstance(signal, dict) else signal.score)
        weighted = max(0.0, min(1.0, score * LAYER_WEIGHTS.get(layer, 0.0)))
        miss *= 1.0 - weighted
    return min(1.0, max(0.0, 1.0 - miss))


def incident_qualifies(
    signals: Sequence[Signal | dict[str, Any]],
    *,
    ml_can_raise_incident_alone: bool = False,
) -> bool:
    if not signals:
        return False
    layers = {s["layer"] if isinstance(s, dict) else s.layer for s in signals}
    scores = [float(s["score"] if isinstance(s, dict) else s.score) for s in signals]
    # ML is advisory by default: its 0.6 weight alone stays below 0.7, and lone ML
    # never raises unless the operator explicitly opts in.
    if layers == {"ml"}:
        if not ml_can_raise_incident_alone:
            return False
        return max(scores) >= ML_LONE_MIN_SCORE
    risk = noisy_or(signals)
    return risk >= RISK_THRESHOLD or len(layers) >= 2


def build_summary(incident: dict[str, Any]) -> str:
    signals = incident["signals"]
    layers = sorted({s["layer"] for s in signals})
    techniques = incident["techniques"]
    top = max(signals, key=lambda s: float(s["score"])) if signals else None
    top_reason = top["reason"][:100] if top else "no signals"
    tech_text = ", ".join(techniques) if techniques else "none"
    return (
        f"{incident['state'].capitalize()} incident on {incident['host']} "
        f"({len(signals)} signal(s) across {', '.join(layers)}; risk {incident['risk_score']:.2f}; "
        f"techniques {tech_text}). Top finding: {top_reason}"
    )


def _signal_from_db_row(row: dict[str, Any]) -> dict[str, Any]:
    """Convert a stored signal row to the contract dict used inside incidents."""
    signal = signal_from_row(row)
    return signal.model_dump(mode="json")


def _merge_signals(
    existing: list[dict[str, Any]], pending: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {s["signal_id"]: s for s in existing}
    for signal in pending:
        by_id.setdefault(signal["signal_id"], signal)
    return sorted(by_id.values(), key=lambda s: (s["ts"], s["signal_id"]))


def _find_candidate(
    conn: Any, host: str, tree_root: str, signal_ts: float
) -> dict[str, Any] | None:
    rows = conn.execute(
        "SELECT * FROM incidents WHERE host = ? AND tree_root = ? AND state != 'closed' "
        "ORDER BY last_ts DESC",
        (host, tree_root),
    ).fetchall()
    for row in rows:
        incident = row_to_incident(row)
        if abs(signal_ts - iso_to_epoch(incident["last_ts"])) <= WINDOW_SECONDS:
            return incident
    return None


def _pending_signals(
    conn: Any, host: str, tree_root: str, signal_ts: float
) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM signals WHERE host = ? AND tree_root = ? AND incident_id IS NULL "
        "ORDER BY ts ASC, rowid ASC",
        (host, tree_root),
    ).fetchall()
    pending = []
    for row in rows:
        data = dict(row)
        if abs(signal_ts - iso_to_epoch(data["ts"])) <= WINDOW_SECONDS:
            pending.append(_signal_from_db_row(data))
    return pending


def _mark_incident(conn: Any, signal_ids: Sequence[str], incident_id: str) -> None:
    for signal_id in signal_ids:
        conn.execute(
            "UPDATE signals SET incident_id = ? WHERE signal_id = ?",
            (incident_id, signal_id),
        )


def correlate_signal(
    signal: Signal,
    tree_root: str,
    *,
    db_path: str | Path | None = None,
    ml_can_raise_incident_alone: bool = False,
) -> str | None:
    """Attach one signal to an incident (creating/updating it only if it qualifies)."""
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    signal_ts = iso_to_epoch(signal.ts)

    # Close idle incidents first on their own connection; the write below must not be
    # blocked by a second writer inside an open transaction.
    close_idle_incidents(epoch_to_iso(signal_ts), db_path=db_path)

    with db.connect_db(db_path) as conn:
        init_signals_table(conn)
        init_incidents_table(conn)
        conn.execute(
            "INSERT OR IGNORE INTO signals (signal_id, layer, rule_id, host, ts, process_key, "
            "tree_root, score, technique_id, reason, evidence_event_ids, created_ts) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                signal.signal_id,
                signal.layer,
                signal.rule_id,
                signal.host,
                signal.ts,
                signal.process_key,
                tree_root,
                signal.score,
                signal.technique_id,
                signal.reason,
                json.dumps(signal.evidence_event_ids),
                now,
            ),
        )
        existing_row = conn.execute(
            "SELECT incident_id FROM signals WHERE signal_id = ?", (signal.signal_id,)
        ).fetchone()
        if existing_row is not None and existing_row["incident_id"]:
            return str(existing_row["incident_id"])

        candidate = _find_candidate(conn, signal.host, tree_root, signal_ts)
        pending = _pending_signals(conn, signal.host, tree_root, signal_ts)

        if candidate is None and not incident_qualifies(
            pending, ml_can_raise_incident_alone=ml_can_raise_incident_alone
        ):
            return None

        is_new = candidate is None
        if candidate is None:
            incident_id = str(uuid.uuid4())
            _ = is_new
            incident: dict[str, Any] = {
                "incident_id": incident_id,
                "host": signal.host,
                "tree_root": tree_root,
                "first_ts": min(s["ts"] for s in pending),
                "last_ts": max(s["ts"] for s in pending),
                "process_keys": sorted({s["process_key"] for s in pending}),
                "signals": [],
                "risk_score": 0.0,
                "techniques": [],
                "summary": "",
                "state": "open",
                "created_ts": now,
                "updated_ts": now,
            }
        else:
            incident = candidate
            incident_id = incident["incident_id"]

        merged = _merge_signals(incident["signals"], pending)
        incident["signals"] = merged
        incident["first_ts"] = min([incident["first_ts"], *[s["ts"] for s in merged]])
        incident["last_ts"] = max([incident["last_ts"], *[s["ts"] for s in merged]])
        incident["process_keys"] = sorted({s["process_key"] for s in merged})
        incident["risk_score"] = round(noisy_or(merged), 6)
        incident["techniques"] = sorted(
            {s["technique_id"] for s in merged if s.get("technique_id")}
        )
        # If an existing incident was somehow only weak (not possible) keep it; state preserved.
        incident["updated_ts"] = now
        incident["summary"] = build_summary(incident)
        write_incident(conn, incident)
        _mark_incident(conn, [s["signal_id"] for s in merged], incident_id)
        return incident_id


def correlate_signals(
    signals: Sequence[Signal],
    tree_roots: dict[str, str],
    *,
    db_path: str | Path | None = None,
    ml_can_raise_incident_alone: bool = False,
) -> list[str]:
    """Correlate signals chronologically; return unique incident ids touched."""
    touched: list[str] = []
    for signal in sorted(signals, key=lambda s: (s.ts, s.signal_id)):
        tree_root = tree_roots.get(signal.signal_id) or tree_roots.get(signal.process_key) or signal.process_key
        incident_id = correlate_signal(
            signal,
            tree_root,
            db_path=db_path,
            ml_can_raise_incident_alone=ml_can_raise_incident_alone,
        )
        if incident_id and incident_id not in touched:
            touched.append(incident_id)
    return touched


def close_idle_incidents(
    reference_ts: str | None = None,
    *,
    db_path: str | Path | None = None,
) -> int:
    """Close non-closed incidents idle for more than 10 minutes before reference_ts."""
    ref = iso_to_epoch(reference_ts) if reference_ts is not None else datetime.now(timezone.utc).timestamp()
    cutoff = epoch_to_iso(ref - IDLE_CLOSE_SECONDS)
    with db.connect_db(db_path) as conn:
        init_incidents_table(conn)
        rows = conn.execute(
            "SELECT * FROM incidents WHERE state != 'closed' AND last_ts < ?", (cutoff,)
        ).fetchall()
        for row in rows:
            incident = row_to_incident(row)
            incident["state"] = "closed"
            incident["summary"] = build_summary(incident)
            incident["updated_ts"] = epoch_to_iso(ref)
            write_incident(conn, incident)
    return len(rows)


def mark_contained(incident_id: str, *, db_path: str | Path | None = None) -> bool:
    """Move an incident to 'contained' (policy/response took action)."""
    with db.connect_db(db_path) as conn:
        incident = get_incident_row(conn, incident_id)
        if incident is None:
            return False
        incident["state"] = "contained"
        incident["summary"] = build_summary(incident)
        incident["updated_ts"] = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        write_incident(conn, incident)
    return True


def list_incidents(
    *,
    host: str | None = None,
    state: str | None = None,
    limit: int = 100,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if host is not None:
        clauses.append("host = ?")
        params.append(host)
    if state is not None:
        clauses.append("state = ?")
        params.append(state)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = (
        f"SELECT * FROM incidents {where} ORDER BY last_ts DESC, incident_id LIMIT ?"
    )
    params.append(limit)
    with db.connect_db(db_path) as conn:
        init_incidents_table(conn)
        return [row_to_incident(row) for row in conn.execute(sql, params)]


def get_incident(incident_id: str, *, db_path: str | Path | None = None) -> dict[str, Any] | None:
    from backend.enrichment import processes as enrichment

    with db.connect_db(db_path) as conn:
        incident = get_incident_row(conn, incident_id)
        if incident is None:
            return None
        # Dry-run responses are simulations; surface how many actions would have
        # contained the incident without changing its state.
        from backend.policy import store as response_store

        response_store.init_responses_table(conn)
        response_rows = conn.execute(
            f"SELECT {', '.join(response_store.RESPONSE_COLUMNS)} FROM responses "
            "WHERE incident_id = ? AND status = 'dry_run' "
            "ORDER BY created_ts ASC, response_id ASC",
            (incident_id,),
        ).fetchall()
        simulated = [response_store.row_to_response(row) for row in response_rows]
    incident["would_have_contained"] = len(simulated)
    incident["simulated_actions"] = [
        {
            "response_id": row["response_id"],
            "action": row["action"],
            "target": row["target"],
            "detail": row.get("detail"),
        }
        for row in simulated
    ]
    lineage = ""
    # Use the latest signal's process (fallback: first resolvable process key).
    ordered = sorted(incident["signals"], key=lambda s: (s["ts"], s["signal_id"]), reverse=True)
    keys = [s["process_key"] for s in ordered] + list(incident["process_keys"])
    for key in keys:
        info = enrichment.lineage_for(key, db_path=db_path)
        if info is not None:
            lineage = info["lineage"]
            break
    incident["lineage"] = lineage
    return incident
