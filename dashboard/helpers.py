"""Shared pure formatting/graph helpers used by dashboard pages (easy to unit test)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import networkx as nx
import plotly.graph_objects as go


def parse_ts(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def process_label(row: dict[str, Any]) -> str:
    exe = row.get("exe")
    name = Path(str(exe)).name if exe else "?"
    return f"{name}({row.get('pid', '?')})"


def tree_to_edges(tree: dict[str, Any] | None) -> tuple[list[dict[str, Any]], list[tuple[str, str]]]:
    """Flatten the nested {process, children} API shape into nodes + parent->child edges."""
    nodes: list[dict[str, Any]] = []
    edges: list[tuple[str, str]] = []

    def walk(node: dict[str, Any], parent_key: str | None) -> None:
        process = node.get("process") or node
        key = str(process.get("process_key") or f"{process.get('pid')}:{len(nodes)}")
        nodes.append(process)
        if parent_key is not None:
            edges.append((parent_key, key))
        for child in node.get("children", []) or []:
            walk(child, key)

    if tree:
        walk(tree, None)
    return nodes, edges


def build_tree_figure(tree: dict[str, Any] | None) -> go.Figure:
    """Process tree plot using a networkx layout rendered with plotly."""
    nodes, edges = tree_to_edges(tree)
    fig = go.Figure()
    if not nodes:
        fig.update_layout(title="No process tree data", height=300)
        return fig

    graph = nx.DiGraph()
    for node in nodes:
        graph.add_node(str(node["process_key"]))
    graph.add_edges_from(edges)
    # Deterministic layout so the same incident looks the same on refresh.
    positions = nx.spring_layout(graph, seed=7, k=1.0 / max(1, len(nodes) ** 0.5))
    by_key = {str(node["process_key"]): node for node in nodes}

    edge_x: list[float | None] = []
    edge_y: list[float | None] = []
    for source, target in graph.edges():
        edge_x += [positions[source][0], positions[target][0], None]
        edge_y += [positions[source][1], positions[target][1], None]
    fig.add_trace(
        go.Scatter(
            x=edge_x,
            y=edge_y,
            mode="lines",
            line={"width": 1, "color": "#888"},
            hoverinfo="skip",
        )
    )
    node_x = [positions[key][0] for key in graph.nodes()]
    node_y = [positions[key][1] for key in graph.nodes()]
    labels = [process_label(by_key[key]) for key in graph.nodes()]
    hover = [
        f"{process_label(by_key[key])}<br>user={by_key[key].get('user')}<br>"
        f"cmdline={str(by_key[key].get('cmdline') or '')[:120]}"
        for key in graph.nodes()
    ]
    fig.add_trace(
        go.Scatter(
            x=node_x,
            y=node_y,
            mode="markers+text",
            text=labels,
            textposition="top center",
            hovertext=hover,
            hoverinfo="text",
            marker={"size": 18, "color": "#2b6cb0", "line": {"width": 1, "color": "#fff"}},
        )
    )
    fig.update_layout(
        title=f"Process tree ({len(nodes)} processes)",
        showlegend=False,
        margin={"l": 20, "r": 20, "t": 40, "b": 20},
        height=420,
        xaxis={"visible": False},
        yaxis={"visible": False},
    )
    return fig
