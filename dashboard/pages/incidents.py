"""Incidents page: table, detail timeline, tree graph, techniques, approvals."""

from __future__ import annotations

from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard.client import APIClient
from dashboard.helpers import build_tree_figure


def incident_table_rows(incidents: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "incident_id": inc.get("incident_id"),
            "host": inc.get("host"),
            "state": inc.get("state"),
            "risk": inc.get("risk_score"),
            "first_ts": inc.get("first_ts"),
            "last_ts": inc.get("last_ts"),
            "signals": len(inc.get("signals") or []),
            "techniques": ", ".join(inc.get("techniques") or []),
            "summary": inc.get("summary"),
        }
        for inc in incidents
    ]


def signal_timeline_rows(signals: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ordered = sorted(signals, key=lambda s: (str(s.get("ts", "")), str(s.get("signal_id", ""))))
    return [
        {
            "ts": s.get("ts"),
            "layer": s.get("layer"),
            "rule_id": s.get("rule_id"),
            "score": s.get("score"),
            "technique": s.get("technique_id"),
            "process_key": s.get("process_key"),
            "reason": s.get("reason"),
        }
        for s in ordered
    ]


def signal_timeline_figure(signals: list[dict[str, Any]]) -> go.Figure:
    ordered = sorted(signals, key=lambda s: (str(s.get("ts", "")), str(s.get("signal_id", ""))))
    fig = go.Figure(
        go.Scatter(
            x=[s.get("ts") for s in ordered],
            y=[float(s.get("score", 0.0)) for s in ordered],
            mode="markers+lines",
            text=[f"{s.get('layer')}: {s.get('rule_id') or '—'}" for s in ordered],
            hovertext=[str(s.get("reason") or "") for s in ordered],
            hoverinfo="text+x+y",
            marker={"size": 10},
        )
    )
    fig.update_layout(
        title="Signal timeline",
        xaxis_title="time (UTC)",
        yaxis_title="score",
        yaxis={"range": [0, 1.05]},
        height=300,
        margin={"l": 20, "r": 20, "t": 50, "b": 20},
    )
    return fig


def would_have_contained(detail: dict[str, Any]) -> int:
    return int(detail.get("would_have_contained") or 0)


def response_rows(responses: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "response_id": r.get("response_id"),
            "action": r.get("action"),
            "target": r.get("target"),
            "status": r.get("status"),
            "reason": r.get("reason"),
            "approver": r.get("approver"),
            "detail": r.get("detail"),
        }
        for r in responses
    ]


def render(client: APIClient) -> None:
    st.title("Incidents")
    state_filter = st.selectbox("State", ["all", "open", "contained", "closed"], index=0)
    incidents = client.incidents(
        state=None if state_filter == "all" else state_filter, limit=500
    )
    if not incidents:
        st.info("No incidents match this filter.")
        return

    st.dataframe(pd.DataFrame(incident_table_rows(incidents)), hide_index=True)
    labels = {
        f"{inc['incident_id']} — {inc['host']} risk {inc['risk_score']:.2f} [{inc['state']}]": inc[
            "incident_id"
        ]
        for inc in incidents
    }
    selected_label = st.selectbox("Incident detail", list(labels))
    detail = client.incident(labels[selected_label])

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Host", detail.get("host", "?"))
    col2.metric("Risk", f"{float(detail.get('risk_score', 0.0)):.2f}")
    col3.metric("State", detail.get("state", "?"))
    simulated = would_have_contained(detail)
    col4.metric("Would have contained", simulated)
    if simulated:
        st.caption(
            f"Dry-run simulated {simulated} containment action(s); "
            "incident state is unchanged."
        )
    st.write(detail.get("summary", ""))
    if detail.get("lineage"):
        st.code(detail["lineage"], language="text")

    signals = detail.get("signals") or []
    st.subheader("Timeline and signals")
    if signals:
        st.plotly_chart(signal_timeline_figure(signals))
        st.dataframe(pd.DataFrame(signal_timeline_rows(signals)), hide_index=True)
    else:
        st.info("This incident has no stored signals.")

    st.subheader("ATT&CK techniques")
    techniques = detail.get("techniques") or sorted(
        {s.get("technique_id") for s in signals if s.get("technique_id")}
    )
    if techniques:
        st.write(", ".join(techniques))
    else:
        st.info("No ATT&CK techniques mapped.")

    st.subheader("Process tree")
    tree_root = detail.get("tree_root")
    tree = None
    if tree_root:
        try:
            tree = client.tree(str(tree_root))
        except Exception as exc:  # tree may be missing for old incidents
            st.info(f"Process tree unavailable for {tree_root}: {exc}")
    if tree:
        st.plotly_chart(build_tree_figure(tree))
    else:
        st.info("No process tree found for this incident.")

    st.subheader("Response actions")
    responses = client.responses(incident_id=detail["incident_id"], limit=200)
    if not responses:
        st.info("No response actions recorded for this incident.")
        return
    st.dataframe(pd.DataFrame(response_rows(responses)), hide_index=True)
    for response in responses:
        if response.get("status") != "pending_approval":
            continue
        if st.button(
            f"Approve {response.get('action')} → {response.get('target')}",
            key=f"approve-{response['response_id']}",
        ):
            client.approve_response(str(response["response_id"]), approver="dashboard")
            st.success(f"Approved {response['action']} ({response['response_id']})")
            st.rerun()
