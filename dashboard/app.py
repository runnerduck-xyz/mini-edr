"""mini-edr Streamlit dashboard entry point.

Run: EDR_API_KEY=... python -m streamlit run dashboard/app.py
All data is fetched through APIClient (HTTP + X-API-Key); this app never opens the DB.
"""

from __future__ import annotations

import streamlit as st

from dashboard.client import APIClient
from dashboard.pages import (
    coverage,
    incidents,
    ml_view,
    overview,
    process_explorer,
    system_health,
)

PAGES = {
    "Overview": overview.render,
    "Incidents": incidents.render,
    "Process explorer": process_explorer.render,
    "Detection coverage": coverage.render,
    "ML view": ml_view.render,
    "System health": system_health.render,
}


def main() -> None:
    st.set_page_config(page_title="mini-edr", layout="wide", page_icon="🛡️")
    st.sidebar.title("mini-edr")
    try:
        client = APIClient.from_env()
    except ValueError as exc:
        st.error(str(exc))
        st.stop()
        return

    choice = st.sidebar.radio("Page", list(PAGES))
    st.sidebar.caption(f"Backend: {client.base_url}")
    try:
        PAGES[choice](client)
    except Exception as exc:  # keep the dashboard usable even if one page/API call fails
        st.error(f"Failed to load {choice}: {exc}")
    finally:
        client.close()


if __name__ == "__main__":
    main()
