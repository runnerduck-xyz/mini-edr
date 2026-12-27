"""Overview page: events/min, hosts, last heartbeat and open incidents."""

from __future__ import annotations

from collections import Counter
from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard.client import APIClient
from dashboard.helpers import parse_ts


def events_per_minute(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Bucket events by UTC minute (newest data from GET /events)."""
    counts: Counter[str] = Counter()
    for event in events:
        parsed = parse_ts(event.get("ts"))
        if parsed is not None:
            counts[parsed.strftime("%Y-%m-%dT%H:%MZ")] += 1
    return [{"minute": minute, "events": counts[minute]} for minute in sorted(counts)]


def event_rate_per_minute(stats: dict[str, Any]) -> float:
    total = int(stats.get("total", 0))
    first, last = parse_ts(stats.get("first_ts")), parse_ts(stats.get("last_ts"))
    if first is None or last is None or last <= first:
        return float(total)
    minutes = (last - first).total_seconds() / 60.0
    return round(total / minutes, 2) if minutes > 0 else float(total)


def latest_heartbeat(heartbeats: list[dict[str, Any]]) -> str | None:
    values = [hb.get("last_seen") for hb in heartbeats if hb.get("last_seen")]
    return max(values) if values else None


def render(client: APIClient) -> None:
    st.title("Overview")
    stats = client.stats()
    events = client.events(limit=1000)
    heartbeats = client.heartbeats()
    open_incidents = client.incidents(state="open", limit=1000)

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Events / min", event_rate_per_minute(stats))
    col2.metric("Hosts", len(stats.get("by_host", {})))
    col3.metric("Open incidents", len(open_incidents))
    col4.metric("Last heartbeat", latest_heartbeat(heartbeats) or "never")

    st.caption(f"Stored events: {stats.get('total', 0)} "
               f"({stats.get('first_ts') or '—'} → {stats.get('last_ts') or '—'})")

    minutes = events_per_minute(events)
    if minutes:
        fig = go.Figure(
            go.Bar(
                x=[row["minute"] for row in minutes],
                y=[row["events"] for row in minutes],
                marker_color="#2b6cb0",
            )
        )
        fig.update_layout(
            title="Events per minute (last 1000 stored events)",
            xaxis_title="UTC minute",
            yaxis_title="events",
            margin={"l": 20, "r": 20, "t": 50, "b": 20},
            height=320,
        )
        st.plotly_chart(fig)
    else:
        st.info("No stored events yet. Start the agent with `python -m agent.run_sensors --send`.")

    host_rows = [{"host": host, "events": count} for host, count in stats.get("by_host", {}).items()]
    if host_rows:
        st.subheader("Hosts")
        st.dataframe(pd.DataFrame(host_rows), hide_index=True)

    if heartbeats:
        st.subheader("Heartbeat snapshot")
        rows = [
            {
                "host": hb["host"],
                "last_seen": hb.get("last_seen"),
                "event_rate": hb.get("event_rate"),
                "spool_size": hb.get("spool_size"),
            }
            for hb in heartbeats
        ]
        st.dataframe(pd.DataFrame(rows), hide_index=True)

    if open_incidents:
        st.subheader("Open incidents")
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "incident_id": inc["incident_id"],
                        "host": inc["host"],
                        "risk": inc.get("risk_score"),
                        "last_ts": inc.get("last_ts"),
                        "techniques": ", ".join(inc.get("techniques") or []),
                        "summary": inc.get("summary"),
                    }
                    for inc in open_incidents
                ]
            ),
            hide_index=True,
        )
