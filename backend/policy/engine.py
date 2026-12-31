"""Response policy: classify incident risk, choose actions, apply allowlist/mode.

Thresholds (BUILD_PLAN S10):
- log     : risk < 0.4
- alert   : 0.4 <= risk < 0.75 (or >= 0.75 without the respond condition)
- respond : risk >= 0.75 AND (>= 2 distinct layers OR at least one chain signal)

Respond actions:
- kill_process   : the highest-scoring signal's process
- quarantine_file: that process' exe when it lives in a tmp-class dir and has sha256
- isolate_host   : only when risk >= 0.95 and there are >= 3 signals in the incident
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

from agent.config import load_config
from backend.correlation.store import get_incident_row, init_incidents_table
from backend.policy.allowlist import Allowlist, load_allowlist
from backend.policy.store import create_response, init_responses_table, response_id_for
from backend.storage import db

LOG_THRESHOLD = 0.4
RESPOND_THRESHOLD = 0.75
ISOLATE_RISK_THRESHOLD = 0.95
ISOLATE_MIN_SIGNALS = 3
DEFAULT_ISOLATION_MINUTES = 10.0
DEFAULT_TMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")


def classify_incident(incident: dict[str, Any]) -> str:
    """Return 'log', 'alert' or 'respond' for an incident dict."""
    risk = float(incident.get("risk_score", 0.0))
    signals = incident.get("signals") or []
    layers = {s.get("layer") for s in signals if s.get("layer")}
    has_chain = any(s.get("layer") == "chain" for s in signals)
    if risk < LOG_THRESHOLD:
        return "log"
    if risk >= RESPOND_THRESHOLD and (len(layers) >= 2 or has_chain):
        return "respond"
    return "alert"


def _posixish(value: str) -> str:
    """Normalize Windows separators so containment checks work on any platform."""
    return value.replace("\\", "/")


def is_tmp_path(path: str | None, tmp_dirs: Iterable[str] = DEFAULT_TMP_DIRS) -> bool:
    if not path:
        return False
    normalized_path = _posixish(str(path))
    for directory in tmp_dirs:
        prefix = _posixish(str(directory)).rstrip("/")
        if not prefix:
            continue
        if normalized_path.startswith(prefix + "/"):
            return True
    return False


def _parse_process_key(process_key: str) -> tuple[str, int, float] | None:
    parts = process_key.rsplit(":", 2)
    if len(parts) != 3:
        return None
    host, raw_pid, raw_start = parts
    try:
        return host, int(raw_pid), float(raw_start)
    except ValueError:
        return None


def _process_row(conn: Any, process_key: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT process_key, host, pid, ppid, start_time, exe, cmdline, user, exe_sha256 "
        "FROM processes WHERE process_key = ?",
        (process_key,),
    ).fetchone()
    return dict(row) if row is not None else None


def _top_signal(incident: dict[str, Any]) -> dict[str, Any] | None:
    signals = incident.get("signals") or []
    if not signals:
        return None
    return max(signals, key=lambda s: (float(s.get("score", 0.0)), s.get("ts", "")))


def _backend_ip(config: dict[str, Any]) -> str:
    explicit = str(config.get("backend_ip") or "").strip()
    if explicit:
        return explicit
    hostname = urlparse(str(config.get("backend_url", ""))).hostname
    return hostname or "127.0.0.1"


def _signal_rule_ids(incident: dict[str, Any]) -> list[str | None]:
    return [s.get("rule_id") for s in incident.get("signals") or []]


def propose_actions(
    incident: dict[str, Any],
    *,
    process_row: dict[str, Any] | None,
    config: dict[str, Any],
) -> list[dict[str, Any]]:
    """Build candidate actions for one respond-level incident."""
    top = _top_signal(incident)
    if top is None:
        return []
    process_key = str(top.get("process_key") or "")
    parsed = _parse_process_key(process_key)
    actions: list[dict[str, Any]] = []
    exe = process_row.get("exe") if process_row else None
    user = process_row.get("user") if process_row else None
    sha256 = process_row.get("exe_sha256") if process_row else None

    if parsed is not None:
        _, pid, start_time = parsed
        actions.append(
            {
                "action": "kill_process",
                "target": process_key,
                "params": {
                    "process_key": process_key,
                    "pid": pid,
                    "start_time": start_time,
                    "exe": exe,
                    "user": user,
                },
            }
        )

    tmp_dirs = config.get("tmp_dirs", list(DEFAULT_TMP_DIRS))
    if process_key and exe and sha256 and is_tmp_path(str(exe), tmp_dirs):
        actions.append(
            {
                "action": "quarantine_file",
                "target": str(exe),
                "params": {
                    "path": str(exe),
                    "sha256": str(sha256),
                    "process_key": process_key,
                },
            }
        )

    risk = float(incident.get("risk_score", 0.0))
    signals = incident.get("signals") or []
    if risk >= ISOLATE_RISK_THRESHOLD and len(signals) >= ISOLATE_MIN_SIGNALS:
        host = str(incident.get("host"))
        actions.append(
            {
                "action": "isolate_host",
                "target": host,
                "params": {
                    "host": host,
                    "backend_ip": _backend_ip(config),
                    "revert_minutes": float(
                        config.get("isolation_minutes", DEFAULT_ISOLATION_MINUTES)
                    ),
                },
            }
        )
    return actions


def classify_actions(
    actions: list[dict[str, Any]],
    incident: dict[str, Any],
    allowlist: Allowlist,
    *,
    process_row: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Attach allowed/suppressed decision + reason to each proposed action."""
    exe = process_row.get("exe") if process_row else None
    user = process_row.get("user") if process_row else None
    rule_ids = _signal_rule_ids(incident)
    rule_suppressed = allowlist.rule_ids_match(rule_ids)
    decisions: list[dict[str, Any]] = []
    for action in actions:
        suppress_reason: str | None = None
        if rule_suppressed:
            suppress_reason = "allowlist rule_id match"
        elif allowlist.target_matches(exe, user):
            if allowlist.exe_matches(exe):
                suppress_reason = f"allowlist exe glob match: {exe}"
            else:
                suppress_reason = f"allowlist user match: {user}"
        decisions.append(
            {
                **action,
                "suppressed": suppress_reason is not None,
                "suppress_reason": suppress_reason,
            }
        )
    return decisions


def _respond_reason(incident: dict[str, Any]) -> str:
    signals = incident.get("signals") or []
    layers = sorted({str(s.get("layer")) for s in signals if s.get("layer")})
    chain_ids = [str(s.get("rule_id")) for s in signals if s.get("layer") == "chain"]
    condition = (
        f"chain {','.join(chain_ids) or 'signal'}"
        if chain_ids
        else f"{len(layers)} layers ({','.join(layers)})"
    )
    return (
        f"Policy respond: risk {float(incident.get('risk_score', 0.0)):.2f} >= "
        f"{RESPOND_THRESHOLD:.2f} with {condition}"
    )


def apply_policy_for_incidents(
    incident_ids: Iterable[str],
    *,
    db_path: str | Path | None = None,
    config: dict[str, Any] | None = None,
    allowlist_path: str | Path | None = None,
) -> list[str]:
    """Evaluate policy for incidents and create/keep response records.

    Returns newly created response ids. Deterministic response ids make repeated
    evaluation (ingest + replay) idempotent.
    """
    cfg = config if config is not None else load_config()
    allowlist = (
        load_allowlist(allowlist_path)
        if allowlist_path is not None
        else load_allowlist(cfg.get("allowlist_file"))
    )
    mode = str(cfg.get("response_mode", "approval"))
    if mode not in ("auto", "approval"):
        raise ValueError(f"response_mode must be auto or approval, got {mode!r}")

    created_ids: list[str] = []
    with db.connect_db(db_path) as conn:
        init_incidents_table(conn)
        init_responses_table(conn)
        for incident_id in incident_ids:
            incident = get_incident_row(conn, incident_id)
            if incident is None or incident.get("state") == "closed":
                continue
            if classify_incident(incident) != "respond":
                continue
            top = _top_signal(incident)
            process_key = str(top.get("process_key")) if top else ""
            process_row = _process_row(conn, process_key) if process_key else None
            actions = propose_actions(
                incident, process_row=process_row, config=cfg
            )
            decisions = classify_actions(
                actions, incident, allowlist, process_row=process_row
            )
            reason = _respond_reason(incident)
            for decision in decisions:
                if decision["suppressed"]:
                    status = "suppressed"
                    action_reason = (
                        f"{reason} (suppressed: {decision['suppress_reason']})"
                    )
                else:
                    status = "pending_approval" if mode == "approval" else "queued"
                    action_reason = reason
                _, was_created = create_response(
                    conn,
                    incident_id=incident_id,
                    host=str(incident["host"]),
                    action=decision["action"],
                    target=str(decision["target"]),
                    params=decision["params"],
                    status=status,
                    reason=action_reason,
                )
                if was_created:
                    created_ids.append(
                        response_id_for(
                            incident_id, decision["action"], str(decision["target"])
                        )
                    )
    return created_ids


def evaluate_incident(
    incident_id: str,
    *,
    db_path: str | Path | None = None,
    config: dict[str, Any] | None = None,
    allowlist_path: str | Path | None = None,
) -> list[str]:
    return apply_policy_for_incidents(
        [incident_id],
        db_path=db_path,
        config=config,
        allowlist_path=allowlist_path,
    )


__all__ = [
    "LOG_THRESHOLD",
    "RESPOND_THRESHOLD",
    "ISOLATE_RISK_THRESHOLD",
    "classify_incident",
    "propose_actions",
    "apply_policy_for_incidents",
    "evaluate_incident",
    "is_tmp_path",
]
