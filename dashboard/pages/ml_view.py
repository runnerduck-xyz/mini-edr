"""ML view: score distribution of ML signals against the configured threshold."""

from __future__ import annotations

import os
from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard.client import APIClient


def ml_threshold() -> float:
    raw = os.environ.get("EDR_ML_THRESHOLD")
    try:
        return float(raw) if raw is not None and raw.strip() else 0.995
    except ValueError:
        return 0.995


def score_summary(signals: list[dict[str, Any]], threshold: float) -> dict[str, Any]:
    scores = [float(s.get("score", 0.0)) for s in signals]
    if not scores:
        return {"count": 0, "above": 0, "below": 0, "mean": None, "min": None, "max": None}
    return {
        "count": len(scores),
        "above": sum(1 for score in scores if score >= threshold),
        "below": sum(1 for score in scores if score < threshold),
        "mean": round(sum(scores) / len(scores), 4),
        "min": round(min(scores), 4),
        "max": round(max(scores), 4),
    }


def score_histogram(signals: list[dict[str, Any]], threshold: float) -> go.Figure:
    fig = go.Figure(
        go.Histogram(
            x=[float(s.get("score", 0.0)) for s in signals],
            nbinsx=20,
            marker_color="#805ad5",
        )
    )
    fig.add_vline(
        x=threshold,
        line_dash="dash",
        line_color="#e53e3e",
        annotation_text=f"threshold {threshold:g}",
        annotation_position="top right",
    )
    fig.update_layout(
        title="ML calibrated score distribution",
        xaxis_title="calibrated score (0-1)",
        yaxis_title="signals",
        xaxis={"range": [0, 1]},
        height=340,
        margin={"l": 20, "r": 20, "t": 50, "b": 20},
    )
    return fig


def render(client: APIClient) -> None:
    st.title("ML view")
    threshold = ml_threshold()
    signals = client.signals(layer="ml", limit=5000)
    st.caption(
        "Only ML signals at or above the detector threshold are stored, so the "
        f"histogram shows emitted scores; threshold from EDR_ML_THRESHOLD (default 0.995). "
        f"Current threshold: {threshold:g}"
    )
    if not signals:
        st.info(
            "No ML signals stored. Enable `ml_models` in config.yaml and run detection."
        )
        return

    summary = score_summary(signals, threshold)
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("ML signals", summary["count"])
    col2.metric(">= threshold", summary["above"])
    col3.metric("Mean score", summary["mean"])
    col4.metric("Max score", summary["max"])

    st.plotly_chart(score_histogram(signals, threshold))

    rows = [
        {
            "ts": s.get("ts"),
            "host": s.get("host"),
            "rule_id": s.get("rule_id"),
            "score": s.get("score"),
            "technique": s.get("technique_id"),
            "reason": s.get("reason"),
            "process_key": s.get("process_key"),
        }
        for s in sorted(signals, key=lambda item: str(item.get("ts", "")))
    ]
    st.subheader("ML signals")
    st.dataframe(pd.DataFrame(rows), hide_index=True)
