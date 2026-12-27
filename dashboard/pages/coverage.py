"""Detection coverage page: ATT&CK technique heatmap of what fired."""

from __future__ import annotations

from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard.client import APIClient


def coverage_matrix(signals: list[dict[str, Any]]) -> pd.DataFrame:
    """Rows = technique ids (or 'unmapped'), columns = detection layers, cells = counts."""
    counts: dict[str, dict[str, int]] = {}
    for signal in signals:
        technique = str(signal.get("technique_id") or "unmapped")
        layer = str(signal.get("layer") or "unknown")
        counts.setdefault(technique, {})
        counts[technique][layer] = counts[technique].get(layer, 0) + 1
    if not counts:
        return pd.DataFrame()
    layers = sorted({layer for row in counts.values() for layer in row})
    frame = pd.DataFrame(
        [[counts.get(tech, {}).get(layer, 0) for layer in layers] for tech in sorted(counts)],
        index=sorted(counts),
        columns=layers,
    )
    return frame


def coverage_heatmap(matrix: pd.DataFrame) -> go.Figure:
    fig = go.Figure(
        go.Heatmap(
            z=matrix.values.tolist(),
            x=list(matrix.columns),
            y=list(matrix.index),
            colorscale="Blues",
            text=matrix.values.tolist(),
            texttemplate="%{text}",
            hovertemplate="technique=%{y}<br>layer=%{x}<br>signals=%{z}<extra></extra>",
        )
    )
    fig.update_layout(
        title="ATT&CK techniques that fired by detection layer",
        xaxis_title="detection layer",
        yaxis_title="ATT&CK technique",
        height=max(320, 28 * len(matrix.index) + 120),
        margin={"l": 20, "r": 20, "t": 50, "b": 20},
    )
    return fig


def render(client: APIClient) -> None:
    st.title("Detection coverage")
    signals = client.signals(limit=5000)
    if not signals:
        st.info("No signals stored yet; run detections (ingest or replay) to populate coverage.")
        return

    matrix = coverage_matrix(signals)
    st.caption(
        f"{len(signals)} signals across {len(matrix.index)} ATT&CK technique(s) "
        f"and {len(matrix.columns)} layer(s)"
    )
    st.plotly_chart(coverage_heatmap(matrix))
    st.dataframe(matrix)

    by_rule = (
        pd.DataFrame(signals)
        .groupby(["layer", "rule_id"], dropna=False)
        .size()
        .reset_index(name="signals")
        .sort_values("signals", ascending=False)
    )
    st.subheader("Signals by rule")
    st.dataframe(by_rule, hide_index=True)
