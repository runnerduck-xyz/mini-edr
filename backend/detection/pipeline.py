"""Detection pipeline: enrich events, run every detector, store signals.

The same function runs at ingest (via FastAPI BackgroundTasks) and offline via
`python -m backend.detection.replay`, so live and replayed results agree.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

from agent.config import load_config
from agent.schema import Event
from backend.detection.base import Detector, Signal
from backend.detection.ioc import IOCDetector
from backend.detection.rules import RuleDetector
from backend.detection.store import insert_signals
from backend.enrichment import processes as enrichment
from backend.storage import db


@lru_cache(maxsize=8)
def _default_detectors(rules_dir: str, iocs_dir: str) -> tuple[Detector, ...]:
    return (
        IOCDetector(iocs_dir),
        RuleDetector.from_dir(rules_dir),
    )


def build_detectors(config: dict[str, Any] | None = None) -> list[Detector]:
    """Create the configured detection layers (IOC, rules, and later chains/ML)."""
    cfg = config if config is not None else load_config()
    rules_dir = str(Path(cfg["rules_dir"]))
    iocs_dir = str(Path(cfg["iocs_dir"]))
    return list(_default_detectors(rules_dir, iocs_dir))


def clear_detector_cache() -> None:
    _default_detectors.cache_clear()


def _enrich_events(events: list[Event], db_path: str | Path | None) -> list[Any]:
    """Enrich a batch using a per-host snapshot of the processes table."""
    cache: dict[str, list[dict[str, Any]]] = {}
    enriched = []
    for event in sorted(events, key=lambda e: e.ts):
        if event.host not in cache:
            with db.connect_db(db_path) as conn:
                cache[event.host] = enrichment.list_host_processes(conn, event.host)
        enriched.append(enrichment.enrich_row(cache[event.host], event))
    return enriched


def run_detection(
    events: list[Event],
    *,
    db_path: str | Path | None = None,
    detectors: list[Detector] | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Enrich + evaluate + persist signals (+ correlation/policy in later stages)."""
    if not events:
        return {"events": 0, "signals": 0, "incidents": 0}

    active = detectors if detectors is not None else build_detectors(config)
    new_signals: list[Signal] = []
    for enriched in _enrich_events(events, db_path):
        for detector in active:
            new_signals.extend(detector.evaluate(enriched))
    inserted = insert_signals(new_signals, db_path=db_path)
    return {"events": len(events), "signals": len(inserted), "incidents": 0}
