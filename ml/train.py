"""Train an L4 ML model on a dataset (or synthetic development stream).

Usage:
    python -m ml.train --dataset syn-001 --model iforest
    python -m ml.train --synthetic --model iforest --id iforest-synth-v2 --seed 42
    python -m ml.train --synthetic --model seq --id seq-synth-v2 --seed 42 --device auto

The model directory is models/<id>/ with metadata.json (data id, features, params,
metrics, sha256, date). The model is also registered in data/registry.json.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import time
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import torch
from sklearn.ensemble import IsolationForest

from agent.config import load_config
from agent.schema import Event
from backend.correlation.tree import DEFAULT_STOP_SET, tree_root_for_enriched
from backend.enrichment.processes import EnrichedEvent
from eval.simulator import generate_labeled_events
from ml.calibration import ECDFCalibrator
from ml.export_dataset import register_artifact
from ml.features import (
    EXEC_FEATURE_NAMES,
    FeatureStats,
    enrich_events_in_memory,
    extract_exec_features,
    token_sequences_by_tree,
)
from ml.models import (
    save_iforest_bundle,
    save_sequence_bundle,
    write_metadata,
)
from ml.seq import (
    DEFAULT_SPAN,
    DEFAULT_WINDOW,
    iter_sequence_raw_scores,
    raw_score_tokens,
    resolve_device,
    train_sequence_model,
)

DEFAULT_THRESHOLD = 0.995
TEST_FRACTION_NOTE = "70% train / 15% benign validation / 15% benign test + attacks (split by process tree)"
ALERT_THRESHOLDS = (0.9, 0.99, 0.995, 0.999)
TARGET_BENIGN_ALERT_RATE = 0.005


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def runtime_metadata(device: str) -> dict[str, Any]:
    """Device and torch/CUDA runtime recorded in every model's metadata."""
    return {
        "device": device,
        "torch_version": torch.__version__,
        "torch_cuda_version": torch.version.cuda,
        "cuda_available": bool(torch.cuda.is_available()),
    }


def _split_three(items: list[Any]) -> tuple[list[Any], list[Any], list[Any]]:
    """Chronological 70/15/15 split without reusing an item across splits."""
    n = len(items)
    if n == 0:
        return [], [], []
    if n == 1:
        return items, [], []
    if n == 2:
        return items[:1], items[1:], []
    train_end = min(max(1, int(n * 0.7)), n - 2)
    calib_end = min(max(train_end + 1, int(n * 0.85)), n - 1)
    return items[:train_end], items[train_end:calib_end], items[calib_end:]


def _session_groups(
    ordered: list[EnrichedEvent],
    stop_set: tuple[str, ...] | list[str],
) -> dict[tuple[str, str], list[EnrichedEvent]]:
    """Group events by process tree, keeping a stop-set daemon with the session it spawned.

    `sshd` is in the stop set, so its own exec event forms a one-event tree separate
    from the bash tree it starts. Left alone, a random split could place a session's
    sshd in one split and its shell in another (and leave calibration/test with only
    one-event daemon trees). Here any group whose events have an ancestor in another
    group is merged with that ancestor group, so one login session is one unit.
    """
    groups: dict[tuple[str, str], list[EnrichedEvent]] = {}
    for item in ordered:
        root = tree_root_for_enriched(item, stop_set)
        groups.setdefault((item.event.host, root), []).append(item)

    merged: dict[tuple[str, str], list[EnrichedEvent]] = {
        key: list(items) for key, items in groups.items()
    }
    for key in list(groups):
        if key not in merged:
            continue  # already absorbed into a child session group
        host = key[0]
        ancestor_keys: set[tuple[str, str]] = set()
        for item in groups[key]:
            for ancestor in item.ancestors:
                ancestor_key = (host, str(ancestor.get("process_key")))
                if ancestor_key != key and ancestor_key in groups:
                    ancestor_keys.add(ancestor_key)
        for ancestor_key in sorted(ancestor_keys):
            if ancestor_key in merged and ancestor_key != key:
                ancestor_events = merged.pop(ancestor_key)
                # Daemon events precede the shell events (chronological order kept).
                merged[key] = ancestor_events + merged[key]
    return merged


def split_by_process_tree(
    items: list[EnrichedEvent],
    stop_set: tuple[str, ...] | list[str] = DEFAULT_STOP_SET,
    seed: int = 0,
) -> tuple[list[EnrichedEvent], list[EnrichedEvent], list[EnrichedEvent]]:
    """Split benign events by process tree so no session leaks across splits.

    Events in the same (host, tree_root) share a session/shell, so whole sessions are
    kept together (a stop-set daemon such as sshd stays with the shell it spawned).
    Sessions are shuffled with a fixed seed before the 70/15/15 split instead of
    splitting chronologically: with time-of-day features (hour_sin/cos) a chronological
    split makes the calibration/test trees systematically out-of-distribution relative
    to training, which skews both the ECDF calibration and the reported metrics.
    """
    ordered = sorted(items, key=lambda item: item.event.ts)
    groups = _session_groups(ordered, stop_set)
    keys = list(groups)
    random.Random(seed).shuffle(keys)
    train_keys, calib_keys, test_keys = _split_three(keys)

    def flatten(bucket: list[tuple[str, str]]) -> list[EnrichedEvent]:
        return [item for key in bucket for item in groups[key]]

    return flatten(train_keys), flatten(calib_keys), flatten(test_keys)


def _benign_alert_rates(benign_scores: list[float]) -> dict[str, float | None]:
    """Benign alert rate at the fixed candidate thresholds."""
    if not benign_scores:
        return {f"{threshold:g}": None for threshold in ALERT_THRESHOLDS}
    return {
        f"{threshold:g}": round(
            sum(1 for score in benign_scores if score >= threshold)
            / len(benign_scores),
            4,
        )
        for threshold in ALERT_THRESHOLDS
    }


def _recommended_threshold(benign_scores: list[float]) -> float | None:
    """Lowest threshold whose held-out benign alert rate is <= 0.5%.

    Detector alerts are `score >= threshold`, so the threshold must be strictly
    above the highest score we allow to alert. Rounded up to 4 decimals.
    """
    if not benign_scores:
        return None
    allowed = int(math.floor(TARGET_BENIGN_ALERT_RATE * len(benign_scores)))
    ordered = sorted(benign_scores, reverse=True)
    if allowed >= len(ordered):
        return 0.0
    cutoff = ordered[allowed]
    # Smallest 4-decimal threshold strictly greater than cutoff.
    candidate = (math.floor(cutoff * 10000.0) + 1.0) / 10000.0
    return round(min(1.0, candidate), 4)


def load_training_data(
    *,
    dataset_id: str | None,
    synthetic: bool,
    seed: int,
    datasets_dir: str | Path,
    n_benign_sessions: int = 480,
    n_attack_sessions: int = 110,
) -> tuple[list[Event], dict[str, str], str]:
    """Return (events, labels by event_id, resolved data id)."""
    if synthetic:
        items = generate_labeled_events(
            seed=seed,
            n_benign_sessions=n_benign_sessions,
            n_attack_sessions=n_attack_sessions,
        )
        events = [item.event for item in items]
        labels = {item.event.event_id: item.label for item in items}
        return events, labels, dataset_id or "synthetic"

    if not dataset_id:
        raise ValueError("provide --dataset <id> or --synthetic")
    folder = Path(datasets_dir) / dataset_id
    parquet = folder / "events.parquet"
    if not parquet.exists():
        raise FileNotFoundError(f"dataset not found: {parquet}")
    import pandas as pd

    frame = pd.read_parquet(parquet, columns=["raw_json"])
    events = [Event.model_validate_json(raw) for raw in frame["raw_json"].tolist()]
    # Dataset exports have no ground-truth labels; treat all stored events as benign.
    labels = {event.event_id: "benign" for event in events}
    return events, labels, dataset_id


def evaluate_scores(
    scored: Sequence[tuple[float, str]], *, threshold: float
) -> dict[str, Any]:
    """Compact metrics for calibrated (score, label) pairs."""
    from sklearn.metrics import roc_auc_score

    if not scored:
        return {"n_scored": 0, "threshold": threshold}
    scores = [float(score) for score, _ in scored]
    labels = [label for _, label in scored]
    benign = [score for score, label in scored if label == "benign"]
    attacks = [score for score, label in scored if label == "attack"]
    benign_alerts = sum(1 for score in benign if score >= threshold)
    metrics: dict[str, Any] = {
        "n_scored": len(scored),
        "threshold": threshold,
        "benign_alert_rate": round(benign_alerts / len(benign), 4)
        if benign
        else None,
        "benign_alert_rates": _benign_alert_rates(benign),
    }
    metrics["recommended_threshold"] = _recommended_threshold(benign)
    if benign:
        metrics["benign_signal_rate_per_1000"] = round(
            1000.0 * benign_alerts / len(benign), 3
        )
    if attacks:
        attack_alerts = sum(1 for score in attacks if score >= threshold)
        metrics["attack_recall"] = round(attack_alerts / len(attacks), 4)
        metrics["attack_signal_rate_per_1000"] = round(
            1000.0 * attack_alerts / len(attacks), 3
        )
    if benign and attacks:
        y_true = [1 if label == "attack" else 0 for label in labels]
        if len(set(y_true)) == 2:
            metrics["roc_auc"] = round(float(roc_auc_score(y_true, scores)), 4)
        tp = sum(1 for score, label in scored if label == "attack" and score >= threshold)
        fp = sum(1 for score, label in scored if label == "benign" and score >= threshold)
        metrics["precision"] = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    return metrics


def train_iforest(
    *,
    events: list[Event],
    labels: dict[str, str],
    model_id: str,
    data_id: str,
    synthetic: bool,
    seed: int,
    threshold: float,
    models_dir: str | Path,
    registry_path: str | Path,
    stop_set: tuple[str, ...] | list[str] = DEFAULT_STOP_SET,
) -> dict[str, Any]:
    """Train Model A (Isolation Forest) on per-process_exec features."""
    enriched = enrich_events_in_memory(events)
    execs = [e for e in enriched if e.event.type == "process_exec"]
    benign_execs = sorted(
        [e for e in execs if labels.get(e.event.event_id, "benign") == "benign"],
        key=lambda item: item.event.ts,
    )
    train_events, calib_events, test_benign = split_by_process_tree(
        benign_execs, stop_set, seed=seed
    )
    test_events = test_benign + [
        e for e in execs if labels.get(e.event.event_id) == "attack"
    ]
    if len(train_events) < 2:
        raise ValueError("need at least two benign process_exec events to train")
    if not calib_events:
        raise ValueError("need at least two benign process trees for calibration")

    stats = FeatureStats.from_enriched(train_events)
    matrix = np.asarray(
        [extract_exec_features(event, stats) for event in train_events], dtype=float
    )
    # max_features=0.5: only ~2 of the 11 exec features separate attacks (rarity), so
    # sampling half the features per split stops noisy features from diluting the
    # path-length score (ROC AUC 0.67 -> ~0.73 on synthetic data).
    n_estimators = 200
    max_features = 0.5
    sklearn_model = IsolationForest(
        n_estimators=n_estimators,
        max_features=max_features,
        contamination="auto",
        random_state=seed,
        n_jobs=1,
    )
    sklearn_model.fit(matrix)

    def raw_of(event: EnrichedEvent) -> float:
        features = np.asarray([extract_exec_features(event, stats)], dtype=float)
        return float(-sklearn_model.score_samples(features)[0])

    calib_raw = [raw_of(event) for event in calib_events]
    calibrator = ECDFCalibrator(calib_raw)

    scored: list[tuple[float, str]] = []
    latencies_ms: list[float] = []
    for event in test_events:
        start = time.perf_counter()
        raw = raw_of(event)
        score = calibrator.transform(raw)
        latencies_ms.append((time.perf_counter() - start) * 1000.0)
        scored.append((score, labels.get(event.event.event_id, "benign")))

    metrics = evaluate_scores(scored, threshold=threshold)
    if latencies_ms:
        metrics["scoring_latency_ms_mean"] = round(float(np.mean(latencies_ms)), 4)
        metrics["scoring_latency_ms_p95"] = round(
            float(np.percentile(latencies_ms, 95)), 4
        )

    model_dir = Path(models_dir) / model_id
    artifact, digest = save_iforest_bundle(
        model_dir,
        model_id=model_id,
        sklearn_model=sklearn_model,
        stats=stats,
        calibrator=calibrator,
    )
    created = _now_iso()
    metadata: dict[str, Any] = {
        "id": model_id,
        "kind": "iforest",
        "algorithm": "isolation-forest",
        "data_id": data_id,
        "trained_on": data_id,
        "synthetic": synthetic,
        "features": list(EXEC_FEATURE_NAMES),
        "params": {
            "n_estimators": n_estimators,
            "max_features": max_features,
            "contamination": "auto",
            "random_state": seed,
            "train_events": len(train_events),
            "calibration_events": len(calib_events),
            "calibration_method": "benign-validation ECDF",
            "split": "70/15/15 by process tree, seeded shuffle",
        },
        "metrics": metrics,
        "benign_alert_rates": metrics["benign_alert_rates"],
        "recommended_threshold": metrics["recommended_threshold"],
        "threshold": threshold,
        "artifact": artifact.name,
        "sha256": digest,
        "registry_path": str(registry_path),
        "date": date.today().isoformat(),
        "created_ts": created,
        **runtime_metadata("cpu"),
    }
    write_metadata(model_dir, metadata)
    register_artifact(_registry_entry(model_dir, metadata), registry_path)
    return metadata


def train_seq(
    *,
    events: list[Event],
    labels: dict[str, str],
    model_id: str,
    data_id: str,
    synthetic: bool,
    seed: int,
    threshold: float,
    epochs: int,
    models_dir: str | Path,
    registry_path: str | Path,
    stop_set: tuple[str, ...] | list[str] = DEFAULT_STOP_SET,
    device: str = "auto",
) -> dict[str, Any]:
    """Train Model B (DeepLog-style LSTM next-token predictor) per tree."""
    enriched = enrich_events_in_memory(events)
    benign = sorted(
        [e for e in enriched if labels.get(e.event.event_id, "benign") == "benign"],
        key=lambda item: item.event.ts,
    )
    train_events, calib_events, test_benign = split_by_process_tree(
        benign, stop_set, seed=seed
    )
    attack_events = [
        e for e in enriched if labels.get(e.event.event_id) == "attack"
    ]

    def sequences_for(items: list[EnrichedEvent]) -> list[tuple[list[str], list[str]]]:
        grouped = token_sequences_by_tree(items, stop_set)
        result: list[tuple[list[str], list[str]]] = []
        for key in sorted(grouped):
            pairs = grouped[key]
            tokens = [token for _, token in pairs]
            ids = [event_id for event_id, _ in pairs]
            result.append((tokens, ids))
        return result

    train_sequences = [tokens for tokens, _ in sequences_for(train_events) if len(tokens) >= 2]
    if not train_sequences:
        raise ValueError("need at least one benign tree sequence with two events")

    resolved_device = resolve_device(device)
    model, vocab, params = train_sequence_model(
        train_sequences,
        seed=seed,
        epochs=epochs,
        window=DEFAULT_WINDOW,
        device=resolved_device,
    )
    window = int(params["window"])
    span = DEFAULT_SPAN

    calib_sequences = [tokens for tokens, _ in sequences_for(calib_events) if len(tokens) >= 2]
    if not calib_sequences:
        raise ValueError("need at least two benign process trees for calibration")
    calib_raw = iter_sequence_raw_scores(
        model, vocab, calib_sequences, window=window, span=span
    )
    if not calib_raw:
        raise ValueError("no calibration scores for sequence model")
    calibrator = ECDFCalibrator(calib_raw)

    evaluated: list[tuple[list[str], list[str]]] = (
        sequences_for(test_benign) + sequences_for(attack_events)
    )
    scored: list[tuple[float, str]] = []
    latencies_ms: list[float] = []
    for tokens, ids in evaluated:
        if len(tokens) < 2:
            continue
        for index in range(1, len(tokens)):
            slice_tokens = tokens[max(0, index - window) : index + 1]
            start = time.perf_counter()
            raw = raw_score_tokens(
                model, vocab, slice_tokens, window=window, span=span
            )
            score = calibrator.transform(raw) if raw is not None else 0.0
            latencies_ms.append((time.perf_counter() - start) * 1000.0)
            scored.append((score, labels.get(ids[index], "benign")))

    metrics = evaluate_scores(scored, threshold=threshold)
    if latencies_ms:
        metrics["scoring_latency_ms_mean"] = round(float(np.mean(latencies_ms)), 4)
        metrics["scoring_latency_ms_p95"] = round(
            float(np.percentile(latencies_ms, 95)), 4
        )

    model_dir = Path(models_dir) / model_id
    save_params = {**params, "span": span}
    artifact, digest = save_sequence_bundle(
        model_dir,
        model_id=model_id,
        model=model,
        vocab=vocab,
        calibrator=calibrator,
        params=save_params,
    )
    created = _now_iso()
    metadata: dict[str, Any] = {
        "id": model_id,
        "kind": "seq",
        "algorithm": "lstm-next-token",
        "data_id": data_id,
        "trained_on": data_id,
        "synthetic": synthetic,
        "features": ["exe_basename", "NET:port_class", "FILE:path_class"],
        "vocab_size": len(vocab),
        "params": {**params, "span": span, "vocab_size": len(vocab)},
        "metrics": metrics,
        "benign_alert_rates": metrics["benign_alert_rates"],
        "recommended_threshold": metrics["recommended_threshold"],
        "threshold": threshold,
        "artifact": artifact.name,
        "config": "config.json",
        "sha256": digest,
        "registry_path": str(registry_path),
        "date": date.today().isoformat(),
        "created_ts": created,
        **runtime_metadata(str(resolved_device)),
    }
    write_metadata(model_dir, metadata)
    register_artifact(_registry_entry(model_dir, metadata), registry_path)
    return metadata


def _registry_entry(model_dir: Path, metadata: dict[str, Any]) -> dict[str, Any]:
    features = metadata["features"]
    features_text = ",".join(features) if isinstance(features, list) else str(features)
    return {
        "id": metadata["id"],
        "kind": "model",
        "algorithm": metadata["algorithm"],
        "features": features_text,
        "trained_on": metadata["trained_on"],
        "metrics": metadata["metrics"],
        "path": str(model_dir),
        "sha256": metadata["sha256"],
        "date": metadata["date"],
        "created_ts": metadata["created_ts"],
    }


def train_model(
    *,
    model: str,
    dataset_id: str | None = None,
    synthetic: bool = False,
    model_id: str | None = None,
    seed: int = 42,
    epochs: int = 25,
    threshold: float = DEFAULT_THRESHOLD,
    device: str = "auto",
    models_dir: str | Path | None = None,
    registry_path: str | Path | None = None,
    datasets_dir: str | Path | None = None,
    stop_set: tuple[str, ...] | list[str] | None = None,
    n_benign_sessions: int = 480,
    n_attack_sessions: int = 110,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Train one model and return its metadata."""
    del db_path  # kept for API symmetry; datasets are loaded from parquet
    config = load_config()
    resolved_models_dir = Path(models_dir if models_dir is not None else config["models_dir"])
    resolved_registry = Path(
        registry_path if registry_path is not None else config["registry_path"]
    )
    resolved_datasets_dir = Path(
        datasets_dir if datasets_dir is not None else config["datasets_dir"]
    )
    resolved_stop_set = tuple(stop_set if stop_set is not None else config.get("tree_stop_set", DEFAULT_STOP_SET))

    events, labels, data_id = load_training_data(
        dataset_id=dataset_id,
        synthetic=synthetic,
        seed=seed,
        datasets_dir=resolved_datasets_dir,
        n_benign_sessions=n_benign_sessions,
        n_attack_sessions=n_attack_sessions,
    )
    if not events:
        raise ValueError("no events available for training")
    trained_id = model_id or f"{model}-{data_id}"

    if model == "iforest":
        return train_iforest(
            events=events,
            labels=labels,
            model_id=trained_id,
            data_id=data_id,
            synthetic=synthetic,
            seed=seed,
            threshold=threshold,
            models_dir=resolved_models_dir,
            registry_path=resolved_registry,
            stop_set=resolved_stop_set,
        )
    if model == "seq":
        return train_seq(
            events=events,
            labels=labels,
            model_id=trained_id,
            data_id=data_id,
            synthetic=synthetic,
            seed=seed,
            threshold=threshold,
            epochs=epochs,
            device=device,
            models_dir=resolved_models_dir,
            registry_path=resolved_registry,
            stop_set=resolved_stop_set,
        )
    raise ValueError(f"unknown model {model!r}; choose iforest or seq")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Train an ML detection model")
    parser.add_argument("--dataset", default=None, help="dataset id from data/datasets")
    parser.add_argument(
        "--synthetic", action="store_true", help="train on the built-in synthetic stream"
    )
    parser.add_argument("--model", choices=("iforest", "seq"), required=True)
    parser.add_argument("--id", dest="model_id", default=None, help="model id / folder name")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--epochs", type=int, default=25)
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD)
    parser.add_argument(
        "--device",
        choices=("auto", "cpu", "cuda"),
        default="auto",
        help="compute device for the sequence model (default: auto)",
    )
    # Defaults match the v2 synthetic training run: ~480 benign + ~110 attack sessions.
    parser.add_argument("--benign-sessions", type=int, default=480)
    parser.add_argument("--attack-sessions", type=int, default=110)
    args = parser.parse_args(argv)
    if not args.synthetic and not args.dataset:
        parser.error("provide --dataset <id> or --synthetic")

    metadata = train_model(
        model=args.model,
        dataset_id=args.dataset,
        synthetic=args.synthetic,
        model_id=args.model_id,
        seed=args.seed,
        epochs=args.epochs,
        threshold=args.threshold,
        device=args.device,
        n_benign_sessions=args.benign_sessions,
        n_attack_sessions=args.attack_sessions,
    )
    print(
        f"trained {metadata['id']} ({metadata['algorithm']}) on {metadata['data_id']}: "
        f"sha256={metadata['sha256']} metrics={json.dumps(metadata['metrics'], sort_keys=True)}"
    )
    if metadata.get("synthetic"):
        metrics = metadata["metrics"]
        print(
            "synthetic signal rate per 1000 events "
            f"@ threshold {metadata['threshold']}: "
            f"benign={metrics.get('benign_signal_rate_per_1000')} "
            f"attack={metrics.get('attack_signal_rate_per_1000')}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
