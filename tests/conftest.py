"""Shared test setup.

This runs before any test module is imported. backend.api.main creates the FastAPI app
at import time, and create_app() refuses to start without EDR_API_KEY, so the key must
exist here. EDR_DB_PATH points at a throwaway file so tests never touch data/edr.db.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest

os.environ["EDR_API_KEY"] = "test-key"
os.environ["EDR_DB_PATH"] = str(
    Path(tempfile.mkdtemp(prefix="mini-edr-tests-")) / "default.db"
)


@pytest.fixture()
def db_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Fresh initialized SQLite file per test, selected via EDR_DB_PATH."""
    from backend.storage import db

    path = tmp_path / "events.db"
    monkeypatch.setenv("EDR_DB_PATH", str(path))
    db.init_db(path)
    return path
