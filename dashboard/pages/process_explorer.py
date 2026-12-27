"""Process explorer page: search, lineage and process tree."""

from __future__ import annotations

from typing import Any

import pandas as pd
import streamlit as st

from dashboard.client import APIClient
from dashboard.helpers import build_tree_figure


def filter_processes(rows: list[dict[str, Any]], query: str) -> list[dict[str, Any]]:
    needle = query.strip().lower()
    if not needle:
        return list(rows)
    fields = ("process_key", "host", "pid", "exe", "cmdline", "user")
    result = []
    for row in rows:
        haystack = " ".join(str(row.get(field) or "") for field in fields).lower()
        if needle in haystack:
            result.append(row)
    return result


def render(client: APIClient) -> None:
    st.title("Process explorer")
    query = st.text_input("Search host, pid, process_key, exe or cmdline", value="")
    rows = client.processes(limit=3000)
    filtered = filter_processes(rows, query)
    st.caption(f"{len(filtered)} of {len(rows)} processes")
    if not filtered:
        st.info("No processes match the search.")
        return

    table_rows = [
        {
            "process_key": row["process_key"],
            "host": row.get("host"),
            "pid": row.get("pid"),
            "ppid": row.get("ppid"),
            "exe": row.get("exe"),
            "user": row.get("user"),
            "cmdline": row.get("cmdline"),
            "last_seen_ts": row.get("last_seen_ts"),
        }
        for row in filtered[:500]
    ]
    st.dataframe(pd.DataFrame(table_rows), hide_index=True)
    keys = [row["process_key"] for row in filtered[:500]]
    selected = st.selectbox("Select process", keys)
    process = next((row for row in filtered if row["process_key"] == selected), None)
    if process is None:
        return

    st.subheader("Process details")
    details = {
        "process_key": process.get("process_key"),
        "exe": process.get("exe"),
        "cmdline": process.get("cmdline"),
        "user": process.get("user"),
        "sha256": process.get("exe_sha256"),
        "source": process.get("source"),
        "first_seen_ts": process.get("first_seen_ts"),
        "last_seen_ts": process.get("last_seen_ts"),
        "exec_count": process.get("exec_count"),
    }
    st.json(details)

    try:
        lineage = client.lineage(selected)
        st.subheader("Lineage")
        st.code(lineage.get("lineage") or "(no lineage)", language="text")
        st.caption(f"parent_known={lineage.get('parent_known')} depth={lineage.get('depth')}")
    except Exception as exc:
        st.info(f"Lineage unavailable: {exc}")

    try:
        tree = client.tree(selected)
        st.subheader("Process tree")
        st.plotly_chart(build_tree_figure(tree))
    except Exception as exc:
        st.info(f"Tree unavailable: {exc}")
