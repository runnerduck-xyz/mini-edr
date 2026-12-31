"""Detection pipeline: enrich events, run every detector, store signals, correlate.

The same function runs at ingest (via FastAPI BackgroundTasks) and offline via
`python -m backend.detection.replay`, so live and replayed results agree.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

from agent.config import load_config, resolve_ml_models
from agent.schema import Event
from backend.correlation import engine as correlation
from backend.correlation.tree import DEFAULT_STOP_SET, tree_root_for_process_key
from backend.detection.base import Detector, Signal
from backend.detection.chains import ChainDetector
from backend.detection.ioc import IOCDetector
from backend.detection.ml import MLDetector
from backend.detection.rules import RuleDetector
from backend.detection.store import insert_signals
from backend.enrichment import processes as enrichment
from backend.policy import engine as policy_engine
from backend.storage import db

# Stateful chain matchers keyed by database + config; live ingest batches share one.
_chain_matchers: dict[tuple[str, str, tuple[str, ...]], ChainDetector] = {}
# Stateful ML detectors (sequence windows) keyed per database + model so streaming
# state persists across batches.
_ml_detectors: dict[tuple[str, str, str, float, tuple[str, ...], str], MLDetector] = {}


@lru_cache(maxsize=8)
def _default_detectors(rules_dir: str, iocs_dir: str) -> tuple[Detector, ...]:
    return (
        IOCDetector(iocs_dir),
        RuleDetector.from_dir(rules_dir),
    )


def build_detectors(config: dict[str, Any] | None = None) -> list[Detector]:
    """Create the stateless configured detection layers (IOC, rules)."""
    cfg = config if config is not None else load_config()
    rules_dir = str(Path(cfg["rules_dir"]))
    iocs_dir = str(Path(cfg["iocs_dir"]))
    return list(_default_detectors(rules_dir, iocs_dir))


def get_chain_detector(
    config: dict[str, Any] | None, db_path: str | Path | None
) -> ChainDetector:
    """One persistent chain matcher per (database, chains dir, stop set)."""
    cfg = config if config is not None else load_config()
    chains_dir = str(Path(cfg["chains_dir"]))
    stop_set = tuple(cfg.get("tree_stop_set", DEFAULT_STOP_SET))
    resolved_db = str(db.resolve_db_path(db_path))
    key = (resolved_db, chains_dir, stop_set)
    detector = _chain_matchers.get(key)
    if detector is None:
        detector = ChainDetector.from_dir(chains_dir, stop_set)
        _chain_matchers[key] = detector
    return detector


def create_ml_detectors(config: dict[str, Any] | None = None) -> list[MLDetector]:
    """Build one fresh ML detector per configured model id (empty when disabled)."""
    cfg = config if config is not None else load_config()
    threshold = float(cfg.get("ml_signal_min_score", 0.995))
    models_dir = cfg.get("models_dir", "models")
    stop_set = tuple(cfg.get("tree_stop_set", DEFAULT_STOP_SET))
    registry_path = cfg.get("registry_path")
    return [
        MLDetector(
            model_spec,
            threshold=threshold,
            models_dir=models_dir,
            stop_set=stop_set,
            registry_path=registry_path,
        )
        for model_spec in resolve_ml_models(cfg)
    ]


def create_ml_detector(config: dict[str, Any] | None = None) -> MLDetector | None:
    """First fresh ML detector from config (None when ML is disabled).

    Kept for callers that run a single model; the pipeline uses
    `create_ml_detectors` so every configured model gets its own detector.
    """
    detectors = create_ml_detectors(config)
    return detectors[0] if detectors else None


def get_ml_detectors(
    config: dict[str, Any] | None, db_path: str | Path | None
) -> list[MLDetector]:
    """One persistent ML detector per (database, model, threshold, stop set)."""
    cfg = config if config is not None else load_config()
    model_specs = resolve_ml_models(cfg)
    if not model_specs:
        return []
    models_dir = str(cfg.get("models_dir", "models"))
    threshold = float(cfg.get("ml_signal_min_score", 0.995))
    stop_set = tuple(cfg.get("tree_stop_set", DEFAULT_STOP_SET))
    registry_path = str(cfg.get("registry_path") or "")
    resolved_db = str(db.resolve_db_path(db_path))
    detectors: list[MLDetector] = []
    for model_spec in model_specs:
        key = (resolved_db, model_spec, models_dir, threshold, stop_set, registry_path)
        detector = _ml_detectors.get(key)
        if detector is None:
            detector = MLDetector(
                model_spec,
                threshold=threshold,
                models_dir=models_dir,
                stop_set=stop_set,
                registry_path=cfg.get("registry_path"),
            )
            _ml_detectors[key] = detector
        detectors.append(detector)
    return detectors


def get_ml_detector(
    config: dict[str, Any] | None, db_path: str | Path | None
) -> MLDetector | None:
    """First persistent ML detector (None when ML is disabled)."""
    detectors = get_ml_detectors(config, db_path)
    return detectors[0] if detectors else None


def clear_detector_cache() -> None:
    _default_detectors.cache_clear()
    _chain_matchers.clear()
    _ml_detectors.clear()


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


def _tree_roots(
    signals: list[Signal],
    stop_set: tuple[str, ...] | list[str],
    db_path: str | Path | None,
) -> dict[str, str]:
    cache: dict[str, str] = {}
    roots: dict[str, str] = {}
    for signal in signals:
        key = signal.process_key
        if key not in cache:
            cache[key] = tree_root_for_process_key(key, stop_set, db_path=db_path)
        roots[signal.signal_id] = cache[key]
    return roots


def run_detection(
    events: list[Event],
    *,
    db_path: str | Path | None = None,
    detectors: list[Detector] | None = None,
    config: dict[str, Any] | None = None,
    chain_detector: Detector | None = None,
    ml_detector: Detector | None = None,
    ml_detectors: list[Detector] | None = None,
) -> dict[str, Any]:
    """Enrich + evaluate + persist signals + correlate into incidents.

    `ml_detectors` runs every given ML detector; `ml_detector` (single) is kept for
    backwards compatibility. With `detectors=None` and no explicit ML detectors the
    persistent per-config ML detectors are used, one per configured model id.
    """
    if not events:
        return {"events": 0, "signals": 0, "incidents": 0}

    cfg = config if config is not None else load_config()
    explicit_ml: list[Detector] = list(ml_detectors or [])
    if ml_detector is not None:
        explicit_ml.insert(0, ml_detector)
    if detectors is None:
        active: list[Detector] = build_detectors(cfg)
        active.append(chain_detector or get_chain_detector(cfg, db_path))
        if ml_detectors is None and ml_detector is None:
            active.extend(get_ml_detectors(cfg, db_path))
        else:
            active.extend(explicit_ml)
    else:
        active = list(detectors)
        if chain_detector is not None:
            active.append(chain_detector)
        active.extend(explicit_ml)

    enriched_events = _enrich_events(events, db_path)
    new_signals: list[Signal] = []
    for detector in active:
        # Detectors may expose a faster batch path (the ML Isolation Forest does);
        # otherwise evaluate event by event in chronological order.
        evaluate_batch = getattr(detector, "evaluate_batch", None)
        if callable(evaluate_batch):
            new_signals.extend(evaluate_batch(enriched_events))
        else:
            for enriched in enriched_events:
                new_signals.extend(detector.evaluate(enriched))

    stop_set = tuple(cfg.get("tree_stop_set", DEFAULT_STOP_SET))
    roots = _tree_roots(new_signals, stop_set, db_path)
    inserted = insert_signals(new_signals, tree_roots=roots, db_path=db_path)
    incident_ids = correlation.correlate_signals(
        inserted,
        roots,
        db_path=db_path,
        ml_can_raise_incident_alone=bool(
            cfg.get("ml_can_raise_incident_alone", False)
        ),
    )
    # Policy runs for every incident touched by new signals; deterministic response
    # ids keep replay/retries idempotent.
    if incident_ids:
        policy_engine.apply_policy_for_incidents(
            incident_ids, db_path=db_path, config=cfg
        )
    return {"events": len(events), "signals": len(inserted), "incidents": len(incident_ids)}
