"""Dataset export (parquet + metadata + registry) and HISTORY registry rendering."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pandas as pd

from agent.schema import new_event
from backend.storage import db
from eval.simulator import generate_labeled_events, events_only
from ml.export_dataset import EVENT_COLUMNS, export_dataset, load_registry
from scripts.update_history_registry import (
    END_MARKER,
    START_MARKER,
    render_registry_tables,
    update_history_registry,
)


def test_export_dataset_writes_parquet_metadata_and_registry(tmp_path: Path) -> None:
    db_path = tmp_path / "events.db"
    db.init_db(db_path)
    events = events_only(generate_labeled_events(seed=4, n_benign_sessions=2, n_attack_sessions=2))
    events = events[:30]
    db.insert_events(events, db_path)
    host = events[0].host
    datasets_dir = tmp_path / "datasets"
    registry_path = tmp_path / "registry.json"

    meta = export_dataset(
        dataset_id="mini",
        host=host,
        db_path=db_path,
        datasets_dir=datasets_dir,
        registry_path=registry_path,
        description="unit test export",
    )

    parquet = datasets_dir / "mini" / "events.parquet"
    assert parquet.exists()
    frame = pd.read_parquet(parquet)
    assert list(frame.columns) == EVENT_COLUMNS
    assert len(frame) == len(events)
    assert meta["counts"]["total"] == len(events)
    assert set(meta["hosts"]) == {host}
    assert meta["time_range"]["first_ts"] == events[0].ts
    assert meta["time_range"]["last_ts"] == events[-1].ts
    assert meta["sha256"] == hashlib.sha256(parquet.read_bytes()).hexdigest()
    metadata_file = datasets_dir / "mini" / "metadata.json"
    assert json.loads(metadata_file.read_text())["sha256"] == meta["sha256"]

    registry = load_registry(registry_path)
    assert len(registry["datasets"]) == 1
    entry = registry["datasets"][0]
    assert entry["id"] == "mini"
    assert entry["sha256"] == meta["sha256"]
    assert entry["events"] == len(events)

    # Re-export same id replaces instead of duplicating.
    export_dataset(
        dataset_id="mini",
        host=host,
        db_path=db_path,
        datasets_dir=datasets_dir,
        registry_path=registry_path,
    )
    assert len(load_registry(registry_path)["datasets"]) == 1


def test_export_empty_dataset_and_time_filter(tmp_path: Path) -> None:
    db_path = tmp_path / "events.db"
    db.init_db(db_path)
    event = new_event(
        "h1", "process_exec",
        ts="2026-01-01T10:00:00.000Z",
        process={"pid": 1, "ppid": 0, "start_time": 1.0, "exe": "/bin/sh"},
    )
    db.insert_events([event], db_path)
    meta = export_dataset(
        dataset_id="empty",
        host="h1",
        since="2026-01-02T00:00:00Z",
        db_path=db_path,
        datasets_dir=tmp_path / "ds",
        registry_path=tmp_path / "reg.json",
    )
    assert meta["counts"]["total"] == 0
    assert meta["time_range"]["first_ts"] is None
    assert pd.read_parquet(tmp_path / "ds" / "empty" / "events.parquet").empty


def test_registry_rendering_and_history_update(tmp_path: Path) -> None:
    registry = {
        "datasets": [
            {
                "id": "ds1",
                "description": "first | dataset",
                "host_env": "h1",
                "collected_on": "2026-01-01",
                "duration": "10.0s",
                "events": 5,
                "path": "data/datasets/ds1",
                "sha256": "abc",
            }
        ],
        "models": [
            {
                "id": "m1",
                "algorithm": "iforest",
                "features": "f1,f2",
                "trained_on": "ds1",
                "metrics": {"auc": 0.9},
                "path": "models/m1",
                "sha256": "def",
                "date": "2026-01-02",
            }
        ],
    }
    rendered = render_registry_tables(registry)
    assert "## Data registry" in rendered and "ds1" in rendered and "first \\| dataset" in rendered
    assert "## Model registry" in rendered and "iforest" in rendered and "ds1" in rendered

    history = tmp_path / "HISTORY.md"
    history.write_text(f"before\n{START_MARKER}\nold\n{END_MARKER}\nafter\n", encoding="utf-8")
    registry_path = tmp_path / "registry.json"
    registry_path.write_text(json.dumps(registry), encoding="utf-8")
    update_history_registry(history, registry_path)
    text = history.read_text()
    assert text.startswith("before\n")
    assert text.endswith("after\n")
    assert "old" not in text
    assert "ds1" in text and "m1" in text
    assert START_MARKER in text and END_MARKER in text
