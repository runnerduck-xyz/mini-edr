"""System health page: host last_seen, spool size and sensor stats."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import pandas as pd
import streamlit as st

from dashboard.client import APIClient
from dashboard.helpers import parse_ts

DEFAULT_STALE_SECONDS = 90.0


def heartbeat_rows(
    heartbeats: list[dict[str, Any]],
    *,
    now: datetime | None = None,
    stale_seconds: float = DEFAULT_STALE_SECONDS,
) -> list[dict[str, Any]]:
    current = now or datetime.now(timezone.utc)
    rows = []
    for heartbeat in heartbeats:
        seen = parse_ts(heartbeat.get("last_seen"))
        age = max(0.0, round((current - seen).total_seconds(), 1)) if seen else None
        rows.append(
            {
                "host": heartbeat.get("host"),
                "last_seen": heartbeat.get("last_seen"),
                "age_seconds": age,
                "healthy": age is not None and age <= stale_seconds,
                "event_rate": heartbeat.get("event_rate"),
                "spool_size": heartbeat.get("spool_size"),
                "sensor_stats": heartbeat.get("sensor_stats") or {},
            }
        )
    return rows


def render(client: APIClient) -> None:
    st.title("System health")
    try:
        health = client.health()
        st.success(f"Backend health: {health.get('status', 'unknown')}")
    except Exception as exc:
        st.error(f"Backend health check failed: {exc}")

    heartbeats = client.heartbeats()
    if not heartbeats:
        st.info("No heartbeats yet. Run `python -m agent.responder --loop` or "
                "`python -m agent.heartbeat --once`.")
        return

    rows = heartbeat_rows(heartbeats)
    stale = [row["host"] for row in rows if not row["healthy"]]
    col1, col2, col3 = st.columns(3)
    col1.metric("Reporting hosts", len(rows))
    col2.metric("Stale hosts", len(stale))
    col3.metric("Total spool bytes", sum(int(r.get("spool_size") or 0) for r in rows))

    table = [
        {key: row[key] for key in ("host", "last_seen", "age_seconds", "healthy", "event_rate", "spool_size")}
        for row in rows
    ]
    st.dataframe(pd.DataFrame(table), hide_index=True)

    st.subheader("Sensor stats")
    for row in rows:
        stats = row["sensor_stats"]
        with st.expander(str(row["host"])):
            if stats:
                st.code(json.dumps(stats, indent=2, sort_keys=True), language="json")
            else:
                st.info("No sensor stats reported.")
