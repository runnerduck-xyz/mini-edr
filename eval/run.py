"""S12 evaluation harness: run the real detection pipeline on labeled synthetic streams.

What it measures
------------------
1. Per-scenario detection: for every simulated attack scenario (A01-A11) and every
   layer combination (ablation), the scenario's events go through
   ``backend.detection.pipeline.run_detection`` on a throwaway SQLite database.
   Reports whether each session was detected, which layers/rules fired and how long
   after the session started the first signal appeared (time-to-detect).
2. Benign false positives: benign-only streams go through the same pipeline; signals
   and incidents per hour are reported per layer combination.
3. ML by threshold: both trained models score a mixed benign+attack stream with the
   signal threshold lowered to 0.0; precision, recall, ROC AUC and benign alert rate
   are computed for a list of thresholds.
4. Backend overhead: wall time, CPU time and RSS change (psutil) of running the
   pipeline over a mixed stream, per layer combination.

All data is SYNTHETIC (eval/simulator.py). Outputs: ``metrics.json``, CSV tables and
PNG figures under ``--out`` (default ``docs/results/``), plus a generated
``docs/RESULTS.md``.

Usage:
    python -m eval.run
    python -m eval.run --out docs/results --report docs/RESULTS.md
    python -m eval.run --quick
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import psutil  # noqa: E402
import torch  # noqa: E402
from sklearn.metrics import precision_recall_curve, roc_auc_score, roc_curve  # noqa: E402

from agent.config import load_config, resolve_ml_models  # noqa: E402
from agent.schema import Event  # noqa: E402
from backend.correlation import engine  # noqa: E402
from backend.correlation.tree import DEFAULT_STOP_SET  # noqa: E402
from backend.detection.chains import ChainDetector  # noqa: E402
from backend.detection.pipeline import (  # noqa: E402
    build_detectors,
    clear_detector_cache,
    create_ml_detectors,
    run_detection,
)
from backend.detection.store import query_signals  # noqa: E402
from backend.storage import db as dbmod  # noqa: E402
from eval.simulator import (  # noqa: E402
    ATTACK_SCENARIOS,
    LabeledEvent,
    events_only,
    generate_labeled_events,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT / "docs" / "results"
DEFAULT_REPORT = REPO_ROOT / "docs" / "RESULTS.md"
DEFAULT_THRESHOLDS = (0.5, 0.9, 0.95, 0.99, 0.995, 0.997, 0.999)

# (display name, Signal.layer values active). A Signal's layer is "ioc", "rule",
# "chain" or "ml" (backend/detection/base.py); the combinations show what each layer
# adds (ablation).
LAYER_COMBOS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("rules", ("rule",)),
    ("chains", ("chain",)),
    ("ml", ("ml",)),
    ("rules+chains", ("rule", "chain")),
    ("ioc+rules+chains", ("ioc", "rule", "chain")),
    ("ioc+rules+chains+ml", ("ioc", "rule", "chain", "ml")),
)
ALL_COMBO_NAME = LAYER_COMBOS[-1][0]
# Report scenarios in their natural A01..A11 order (generation order is ATTACK_SCENARIOS).
SCENARIO_ORDER: tuple[str, ...] = tuple(sorted(ATTACK_SCENARIOS))

SIGNAL_COLUMNS = ("layer", "rule_id", "ts", "score", "evidence_event_ids")


# ---------------------------------------------------------------------------
# Small helpers


def _now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _iso_epoch(ts: str) -> float:
    from datetime import datetime as _dt

    parsed = _dt.fromisoformat(ts.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _slug(name: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in name)


def _new_db(root: Path, name: str) -> Path:
    path = root / f"{_slug(name)}.db"
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{path}{suffix}")
        if candidate.exists():
            candidate.unlink()
    dbmod.init_db(path)
    return path


def split_sessions(items: Sequence[LabeledEvent]) -> list[list[LabeledEvent]]:
    """Split a simulator stream into login sessions (each session starts with sshd)."""
    sessions: list[list[LabeledEvent]] = []
    current: list[LabeledEvent] = []
    for item in items:
        event = item.event
        is_sshd = (
            event.type == "process_exec"
            and event.process is not None
            and event.process.exe == "/usr/sbin/sshd"
        )
        if is_sshd and current:
            sessions.append(current)
            current = []
        current.append(item)
    if current:
        sessions.append(current)
    return sessions


def _build_layers(
    cfg: dict[str, Any], layers: tuple[str, ...]
) -> tuple[list[Any], ChainDetector | None, list[Any]]:
    """Real detector instances for one layer combination (fresh state every run)."""
    stateless = [det for det in build_detectors(cfg) if det.layer in layers]
    chain = (
        ChainDetector.from_dir(cfg["chains_dir"], cfg.get("tree_stop_set", DEFAULT_STOP_SET))
        if "chain" in layers
        else None
    )
    ml_detectors = create_ml_detectors(cfg) if "ml" in layers else []
    return stateless, chain, ml_detectors


def _run_stream(
    events: Sequence[Event],
    cfg: dict[str, Any],
    layers: tuple[str, ...],
    db_file: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Insert events then run the real pipeline; return (signals, incidents)."""
    dbmod.init_db(db_file)
    dbmod.insert_events(list(events), db_file)
    stateless, chain, ml_detectors = _build_layers(cfg, layers)
    run_detection(
        list(events),
        db_path=db_file,
        config={**cfg, "db_path": str(db_file)},
        detectors=stateless,
        chain_detector=chain,
        ml_detectors=ml_detectors,
    )
    signals = query_signals(db_path=db_file, limit=1_000_000)
    incidents = engine.list_incidents(limit=1_000_000, db_path=db_file)
    signals.sort(key=lambda row: (row["ts"], row["signal_id"]))
    return signals, incidents


def _fired_layers(signals: Sequence[dict[str, Any]]) -> list[str]:
    return sorted({f"{signal['layer']}:{signal['rule_id']}" for signal in signals})


def _write_csv(path: Path, rows: Sequence[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames: list[str] = []
    for row in rows:
        for key in row:
            if key not in fieldnames:
                fieldnames.append(key)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _environment() -> dict[str, Any]:
    return {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "torch": torch.__version__,
        "torch_cuda": torch.version.cuda,
        "cuda_available": bool(torch.cuda.is_available()),
        "gpu": torch.cuda.get_device_name(0) if torch.cuda.is_available() else None,
        "cpu_count": psutil.cpu_count(logical=True),
        "physical_memory_gb": round(psutil.virtual_memory().total / (1024**3), 1),
    }


def _active_models(cfg: dict[str, Any]) -> dict[str, Any]:
    """Metadata of every model the ML layer will load."""
    models: dict[str, Any] = {}
    for spec in resolve_ml_models(cfg):
        directory = Path(cfg["models_dir"]) / spec
        metadata_path = directory / "metadata.json"
        if metadata_path.exists():
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            models[spec] = {
                "id": metadata.get("id", spec),
                "algorithm": metadata.get("algorithm"),
                "synthetic": metadata.get("synthetic"),
                "sha256": metadata.get("sha256"),
                "threshold": metadata.get("threshold"),
                "params": metadata.get("params", {}),
                "metrics": metadata.get("metrics", {}),
            }
        else:
            models[spec] = {"id": spec, "error": f"metadata not found at {metadata_path}"}
    return models


# ---------------------------------------------------------------------------
# Part 1: per-scenario detection (ablation)


def evaluate_per_scenario(
    cfg: dict[str, Any],
    work_dir: Path,
    *,
    seed: int,
    sessions_per_scenario: int,
) -> list[dict[str, Any]]:
    """Run every attack scenario alone through every layer combination."""
    items = generate_labeled_events(
        seed=seed,
        n_benign_sessions=0,
        n_attack_sessions=sessions_per_scenario * len(ATTACK_SCENARIOS),
    )
    rows: list[dict[str, Any]] = []
    for combo_name, layers in LAYER_COMBOS:
        for scenario in SCENARIO_ORDER:
            scenario_items = [item for item in items if item.scenario == scenario]
            sessions = split_sessions(scenario_items)
            events = events_only(scenario_items)
            db_file = _new_db(work_dir, f"scenario_{combo_name}_{scenario}")
            clear_detector_cache()
            signals, incidents = _run_stream(events, cfg, layers, db_file)

            delays: list[float] = []
            for session in sessions:
                session_ids = {item.event.event_id for item in session}
                hits = [
                    signal
                    for signal in signals
                    if set(signal["evidence_event_ids"]) & session_ids
                ]
                if hits:
                    first_signal = min(_iso_epoch(signal["ts"]) for signal in hits)
                    delays.append(first_signal - _iso_epoch(session[0].event.ts))
            rows.append(
                {
                    "layers": combo_name,
                    "scenario": scenario,
                    "events": len(events),
                    "sessions": len(sessions),
                    "sessions_detected": len(delays),
                    "session_detection_rate": (
                        round(len(delays) / len(sessions), 4) if sessions else 0.0
                    ),
                    "detected": bool(delays),
                    "signals": len(signals),
                    "incidents": len(incidents),
                    "layers_fired": ";".join(_fired_layers(signals)),
                    "mean_time_to_detect_s": (
                        round(statistics.fmean(delays), 3) if delays else None
                    ),
                    "median_time_to_detect_s": (
                        round(statistics.median(delays), 3) if delays else None
                    ),
                    "min_time_to_detect_s": round(min(delays), 3) if delays else None,
                    "max_time_to_detect_s": round(max(delays), 3) if delays else None,
                }
            )
    return rows


# ---------------------------------------------------------------------------
# Part 2: benign false positives


def evaluate_benign(
    cfg: dict[str, Any],
    work_dir: Path,
    *,
    seeds: Sequence[int],
    sessions_per_seed: int,
) -> list[dict[str, Any]]:
    """Run benign-only streams through every layer combination; count signals/incidents."""
    rows: list[dict[str, Any]] = []
    for combo_name, layers in LAYER_COMBOS:
        for seed in seeds:
            items = generate_labeled_events(
                seed=seed, n_benign_sessions=sessions_per_seed, n_attack_sessions=0
            )
            events = events_only(items)
            hours = (
                _iso_epoch(items[-1].event.ts) - _iso_epoch(items[0].event.ts)
            ) / 3600.0
            db_file = _new_db(work_dir, f"benign_{combo_name}_{seed}")
            clear_detector_cache()
            signals, incidents = _run_stream(events, cfg, layers, db_file)
            by_layer = Counter(signal["layer"] for signal in signals)
            rows.append(
                {
                    "layers": combo_name,
                    "seed": seed,
                    "sessions": sessions_per_seed,
                    "events": len(events),
                    "hours": round(hours, 4),
                    "signals": len(signals),
                    "incidents": len(incidents),
                    "signals_by_layer": json.dumps(dict(sorted(by_layer.items())), sort_keys=True),
                    "layers_fired": ";".join(_fired_layers(signals)),
                    "fp_signals_per_hour": round(len(signals) / hours, 4) if hours > 0 else 0.0,
                    "fp_incidents_per_hour": round(len(incidents) / hours, 4) if hours > 0 else 0.0,
                }
            )
    return rows


def summarise_ablation(
    per_scenario: Sequence[dict[str, Any]],
    benign: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    """One row per layer combination: attack coverage + benign false positives."""
    rows: list[dict[str, Any]] = []
    for combo_name, layers in LAYER_COMBOS:
        scenario_rows = [row for row in per_scenario if row["layers"] == combo_name]
        detected = [row["scenario"] for row in scenario_rows if row["detected"]]
        benign_rows = [row for row in benign if row["layers"] == combo_name]
        benign_hours = sum(row["hours"] for row in benign_rows)
        benign_signals = sum(row["signals"] for row in benign_rows)
        benign_incidents = sum(row["incidents"] for row in benign_rows)
        by_layer: Counter[str] = Counter()
        for row in benign_rows:
            by_layer.update(json.loads(row["signals_by_layer"]))
        rows.append(
            {
                "layers": combo_name,
                "layer_names": "+".join(layers),
                "scenarios_detected": len(detected),
                "scenarios_total": len(ATTACK_SCENARIOS),
                "scenarios_detected_list": ";".join(detected),
                "mean_session_detection_rate": (
                    round(
                        statistics.fmean(
                            row["session_detection_rate"] for row in scenario_rows
                        ),
                        4,
                    )
                    if scenario_rows
                    else 0.0
                ),
                "attack_signals": sum(row["signals"] for row in scenario_rows),
                "benign_events": sum(row["events"] for row in benign_rows),
                "benign_hours": round(benign_hours, 4),
                "benign_signals": benign_signals,
                "benign_incidents": benign_incidents,
                "benign_signals_by_layer": json.dumps(
                    dict(sorted(by_layer.items())), sort_keys=True
                ),
                "benign_fp_incidents_per_hour": (
                    round(benign_incidents / benign_hours, 4) if benign_hours > 0 else 0.0
                ),
                "benign_fp_signals_per_hour": (
                    round(benign_signals / benign_hours, 4) if benign_hours > 0 else 0.0
                ),
            }
        )
    return rows


# ---------------------------------------------------------------------------
# Part 3: ML precision/recall by threshold


def _threshold_rows(
    pairs: Sequence[tuple[float, str]],
    thresholds: Sequence[float],
) -> list[dict[str, Any]]:
    y_true = [1 if label == "attack" else 0 for _, label in pairs]
    y_score = [score for score, _ in pairs]
    auc = float(roc_auc_score(y_true, y_score)) if len(set(y_true)) == 2 else None
    rows: list[dict[str, Any]] = []
    for threshold in thresholds:
        tp = sum(1 for score, label in pairs if score >= threshold and label == "attack")
        fp = sum(1 for score, label in pairs if score >= threshold and label == "benign")
        fn = sum(1 for score, label in pairs if score < threshold and label == "attack")
        tn = sum(1 for score, label in pairs if score < threshold and label == "benign")
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        rows.append(
            {
                "threshold": threshold,
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "tn": tn,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "benign_alert_rate": round(fpr, 6),
                "roc_auc": round(auc, 4) if auc is not None else None,
            }
        )
    return rows


def _curve_rows(
    pairs: Sequence[tuple[float, str]],
) -> list[dict[str, Any]]:
    y_true = [1 if label == "attack" else 0 for _, label in pairs]
    y_score = [score for score, _ in pairs]
    if len(set(y_true)) < 2:
        return []
    fpr, tpr, thresholds = roc_curve(y_true, y_score)
    precision, recall, pr_thresholds = precision_recall_curve(y_true, y_score)
    rows: list[dict[str, Any]] = []
    for index, (f, t) in enumerate(zip(fpr, tpr)):
        threshold = float(thresholds[index]) if index < len(thresholds) else float("inf")
        rows.append(
            {
                "curve": "roc",
                "threshold": round(threshold, 6) if threshold != float("inf") else None,
                "fpr": round(float(f), 6),
                "tpr": round(float(t), 6),
                "precision": None,
                "recall": None,
            }
        )
    for index, (p, r) in enumerate(zip(precision, recall)):
        threshold = (
            float(pr_thresholds[index]) if index < len(pr_thresholds) else float("inf")
        )
        rows.append(
            {
                "curve": "pr",
                "threshold": round(threshold, 6) if threshold != float("inf") else None,
                "fpr": None,
                "tpr": None,
                "precision": round(float(p), 6),
                "recall": round(float(r), 6),
            }
        )
    return rows


def evaluate_ml(
    cfg: dict[str, Any],
    work_dir: Path,
    *,
    seed: int,
    benign_sessions: int,
    attack_sessions: int,
    thresholds: Sequence[float],
) -> dict[str, Any]:
    """Score a mixed stream with every ML model at threshold 0 and evaluate by threshold."""
    items = generate_labeled_events(
        seed=seed, n_benign_sessions=benign_sessions, n_attack_sessions=attack_sessions
    )
    events = events_only(items)
    labels = {item.event.event_id: item.label for item in items}
    scenarios = {item.event.event_id: item.scenario for item in items}
    db_file = _new_db(work_dir, "ml_scores")
    clear_detector_cache()
    low_cfg = {**cfg, "ml_signal_min_score": 0.0}
    signals, _ = _run_stream(events, low_cfg, ("ml",), db_file)

    by_model: dict[str, list[tuple[float, str]]] = {}
    best_per_event: dict[str, tuple[float, str, str]] = {}
    for signal in signals:
        evidence = signal["evidence_event_ids"]
        event_id = evidence[-1] if evidence else None
        if event_id is None:
            continue
        label = labels.get(event_id, "benign")
        score = float(signal["score"])
        model = str(signal["rule_id"] or signal["layer"])
        by_model.setdefault(model, []).append((score, label))
        previous = best_per_event.get(event_id)
        if previous is None or score > previous[0]:
            best_per_event[event_id] = (score, label, model)

    models: dict[str, Any] = {}
    for model, pairs in sorted(by_model.items()):
        y_true = [1 if label == "attack" else 0 for _, label in pairs]
        auc = (
            float(roc_auc_score(y_true, [score for score, _ in pairs]))
            if len(set(y_true)) == 2
            else None
        )
        models[model] = {
            "roc_auc": round(auc, 4) if auc is not None else None,
            "n_scored": len(pairs),
            "attack_events": sum(y_true),
            "benign_events": len(pairs) - sum(y_true),
            "thresholds": _threshold_rows(pairs, thresholds),
            "curves": _curve_rows(pairs),
        }

    combined_pairs = [(score, label) for score, label, _ in best_per_event.values()]
    y_true = [1 if label == "attack" else 0 for _, label in combined_pairs]
    auc = float(roc_auc_score(y_true, [score for score, _ in combined_pairs])) if len(set(y_true)) == 2 else None
    combined = {
        "model": "any-ml-model (max score per event)",
        "roc_auc": round(auc, 4) if auc is not None else None,
        "n_scored": len(combined_pairs),
        "attack_events": sum(y_true),
        "benign_events": len(combined_pairs) - sum(y_true),
        "thresholds": _threshold_rows(combined_pairs, thresholds),
        "curves": _curve_rows(combined_pairs),
    }
    return {
        "stream": {
            "seed": seed,
            "benign_sessions": benign_sessions,
            "attack_sessions": attack_sessions,
            "events": len(events),
            "benign_events": sum(1 for item in items if item.label == "benign"),
            "attack_events": sum(1 for item in items if item.label == "attack"),
            "scenarios": sorted({item.scenario for item in items if item.label == "attack"}),
            "scoring_threshold": 0.0,
        },
        "models": models,
        "combined": combined,
        "event_scenario_counts": dict(
            Counter(scenarios[event_id] for event_id in best_per_event)
        ),
    }


def ml_threshold_csv_rows(ml: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for model, data in ml["models"].items():
        for row in data["thresholds"]:
            rows.append(
                {
                    "model": model,
                    "roc_auc": data["roc_auc"],
                    "n_scored": data["n_scored"],
                    "attack_events": data["attack_events"],
                    "benign_events": data["benign_events"],
                    **row,
                }
            )
    for row in ml["combined"]["thresholds"]:
        rows.append(
            {
                "model": "any-ml-model",
                "roc_auc": ml["combined"]["roc_auc"],
                "n_scored": ml["combined"]["n_scored"],
                "attack_events": ml["combined"]["attack_events"],
                "benign_events": ml["combined"]["benign_events"],
                **row,
            }
        )
    return rows


def ml_curve_csv_rows(ml: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for model, data in ml["models"].items():
        for row in data["curves"]:
            rows.append({"model": model, **row})
    for row in ml["combined"]["curves"]:
        rows.append({"model": "any-ml-model", **row})
    return rows


# ---------------------------------------------------------------------------
# Part 4: backend overhead (psutil)


def evaluate_overhead(
    cfg: dict[str, Any],
    work_dir: Path,
    *,
    events: Sequence[Event],
) -> list[dict[str, Any]]:
    """Wall time, CPU time and RSS change of the pipeline per layer combination."""
    proc = psutil.Process()
    rows: list[dict[str, Any]] = []
    for combo_name, layers in LAYER_COMBOS:
        # Warm-up (also loads models) so the measured run is steady-state.
        clear_detector_cache()
        warm_db = _new_db(work_dir, f"overhead_warm_{combo_name}")
        _run_stream(list(events[:10]), cfg, layers, warm_db)

        db_file = _new_db(work_dir, f"overhead_{combo_name}")
        dbmod.init_db(db_file)
        dbmod.insert_events(list(events), db_file)
        clear_detector_cache()
        load_start = time.perf_counter()
        stateless, chain, ml_detectors = _build_layers(cfg, layers)
        model_load_seconds = time.perf_counter() - load_start

        rss_before = proc.memory_info().rss
        cpu_before = sum(proc.cpu_times()[:2])
        start = time.perf_counter()
        run_detection(
            list(events),
            db_path=db_file,
            config={**cfg, "db_path": str(db_file)},
            detectors=stateless,
            chain_detector=chain,
            ml_detectors=ml_detectors,
        )
        wall_seconds = time.perf_counter() - start
        cpu_seconds = sum(proc.cpu_times()[:2]) - cpu_before
        rss_after = proc.memory_info().rss
        n_events = len(events)
        rows.append(
            {
                "layers": combo_name,
                "events": n_events,
                "wall_seconds": round(wall_seconds, 4),
                "ms_per_event": round(wall_seconds * 1000.0 / n_events, 4),
                "cpu_seconds": round(cpu_seconds, 4),
                "cpu_ms_per_event": round(cpu_seconds * 1000.0 / n_events, 4),
                "model_load_seconds": round(model_load_seconds, 4),
                "rss_before_mb": round(rss_before / (1024 * 1024), 2),
                "rss_after_mb": round(rss_after / (1024 * 1024), 2),
                "rss_delta_mb": round((rss_after - rss_before) / (1024 * 1024), 2),
                "signals": len(query_signals(db_path=db_file, limit=1_000_000)),
            }
        )
    return rows


# ---------------------------------------------------------------------------
# Figures


def _plot_per_scenario(per_scenario: Sequence[dict[str, Any]], path: Path) -> None:
    combos = [name for name, _ in LAYER_COMBOS]
    scenarios = list(SCENARIO_ORDER)
    matrix = []
    for combo in combos:
        row = []
        for scenario in scenarios:
            match = next(
                r
                for r in per_scenario
                if r["layers"] == combo and r["scenario"] == scenario
            )
            row.append(match["session_detection_rate"])
        matrix.append(row)
    fig, ax = plt.subplots(figsize=(11, 4.2), dpi=110)
    image = ax.imshow(matrix, aspect="auto", cmap="RdYlGn", vmin=0.0, vmax=1.0)
    ax.set_xticks(range(len(scenarios)))
    ax.set_xticklabels([s.split("_")[0] for s in scenarios], rotation=0)
    ax.set_yticks(range(len(combos)))
    ax.set_yticklabels(combos, fontsize=8)
    for i, row in enumerate(matrix):
        for j, value in enumerate(row):
            ax.text(
                j,
                i,
                f"{value:.2f}".rstrip("0").rstrip(".") if value else "-",
                ha="center",
                va="center",
                fontsize=7,
                color="black",
            )
    ax.set_title("Session detection rate per scenario x layer combination (synthetic streams)")
    ax.set_xlabel("attack scenario")
    ax.set_ylabel("layers active")
    fig.colorbar(image, ax=ax, label="session detection rate", fraction=0.025)
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path)
    plt.close(fig)


def _plot_ablation(ablation: Sequence[dict[str, Any]], path: Path) -> None:
    names = [row["layers"] for row in ablation]
    detected = [row["scenarios_detected"] for row in ablation]
    fp_rate = [row["benign_fp_incidents_per_hour"] for row in ablation]
    sig_rate = [row["benign_fp_signals_per_hour"] for row in ablation]
    fig, axes = plt.subplots(1, 2, figsize=(11, 3.8), dpi=110)
    axes[0].bar(names, detected, color="#4c78a8")
    axes[0].set_ylim(0, len(ATTACK_SCENARIOS) + 0.5)
    axes[0].set_title("Attack scenarios detected (of 11)")
    axes[0].tick_params(axis="x", rotation=30, labelsize=8)
    for i, value in enumerate(detected):
        axes[0].text(i, value + 0.15, str(value), ha="center", fontsize=8)
    x = range(len(names))
    axes[1].bar([i - 0.2 for i in x], fp_rate, width=0.4, color="#e45756", label="incidents/h")
    axes[1].bar([i + 0.2 for i in x], sig_rate, width=0.4, color="#f58518", label="signals/h")
    axes[1].set_xticks(list(x))
    axes[1].set_xticklabels(names, rotation=30, fontsize=8)
    axes[1].set_title("Benign-only streams: false positives per hour")
    axes[1].legend(fontsize=8)
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path)
    plt.close(fig)


def _plot_ml_curves(ml: dict[str, Any], roc_path: Path, pr_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(5.2, 4.6), dpi=110)
    for model, data in ml["models"].items():
        roc = [row for row in data["curves"] if row["curve"] == "roc"]
        ax.plot(
            [row["fpr"] for row in roc],
            [row["tpr"] for row in roc],
            label=f"{model} (AUC={data['roc_auc']})",
        )
    combined_roc = [row for row in ml["combined"]["curves"] if row["curve"] == "roc"]
    ax.plot(
        [row["fpr"] for row in combined_roc],
        [row["tpr"] for row in combined_roc],
        linestyle="--",
        color="black",
        label=f"any-ml-model (AUC={ml['combined']['roc_auc']})",
    )
    ax.plot([0, 1], [0, 1], color="grey", linewidth=0.8, linestyle=":")
    ax.set_xlabel("benign alert rate (FPR)")
    ax.set_ylabel("attack recall (TPR)")
    ax.set_title("ML layer ROC on the mixed stream")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(roc_path)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(5.2, 4.6), dpi=110)
    for model, data in ml["models"].items():
        pr = [row for row in data["curves"] if row["curve"] == "pr"]
        ax.plot([row["recall"] for row in pr], [row["precision"] for row in pr], label=model)
    combined_pr = [row for row in ml["combined"]["curves"] if row["curve"] == "pr"]
    ax.plot(
        [row["recall"] for row in combined_pr],
        [row["precision"] for row in combined_pr],
        linestyle="--",
        color="black",
        label="any-ml-model",
    )
    ax.set_xlabel("attack recall")
    ax.set_ylabel("precision")
    ax.set_title("ML layer precision-recall on the mixed stream")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(pr_path)
    plt.close(fig)


def _plot_ml_thresholds(ml: dict[str, Any], path: Path) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(11, 4), dpi=110)
    for model, data in ml["models"].items():
        thresholds = [row["threshold"] for row in data["thresholds"]]
        axes[0].plot(
            thresholds,
            [row["recall"] for row in data["thresholds"]],
            marker="o",
            label=model,
        )
        axes[1].plot(
            thresholds,
            [row["benign_alert_rate"] for row in data["thresholds"]],
            marker="o",
            label=model,
        )
    axes[0].set_title("Attack recall by signal threshold")
    axes[0].set_xlabel("threshold")
    axes[0].set_ylabel("recall")
    axes[0].set_ylim(-0.02, 1.02)
    axes[1].set_title("Benign alert rate by signal threshold")
    axes[1].set_xlabel("threshold")
    axes[1].set_ylabel("benign alert rate (FPR)")
    for ax in axes:
        ax.legend(fontsize=8)
        ax.grid(True, alpha=0.3)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def _plot_overhead(overhead: Sequence[dict[str, Any]], path: Path) -> None:
    names = [row["layers"] for row in overhead]
    values = [row["ms_per_event"] for row in overhead]
    fig, ax = plt.subplots(figsize=(8, 3.8), dpi=110)
    ax.bar(names, values, color="#54a24b")
    ax.set_title("Detection pipeline wall time per event (psutil-measured process)")
    ax.set_ylabel("ms / event")
    ax.tick_params(axis="x", rotation=25, labelsize=8)
    for i, value in enumerate(values):
        ax.text(i, value, f"{value:.2f}", ha="center", va="bottom", fontsize=8)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Markdown report


def _fmt(value: Any, digits: int = 3) -> str:
    if value is None:
        return "-"
    if isinstance(value, float):
        text = f"{value:.{digits}f}".rstrip("0").rstrip(".")
        return text if text not in ("", "-0") else "0"
    return str(value)


def _markdown_table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join("---" for _ in headers) + "|",
    ]
    for row in rows:
        lines.append("| " + " | ".join(str(cell) for cell in row) + " |")
    return "\n".join(lines)


def render_results_markdown(
    metrics: dict[str, Any],
    *,
    report_path: Path,
    out_dir: Path,
) -> str:
    """Build docs/RESULTS.md from the metrics dict (paths relative to the report)."""

    def rel(path: str | Path) -> str:
        return os.path.relpath(Path(path), report_path.parent).replace("\\", "/")

    figures = {
        key: Path(out_dir) / value for key, value in metrics["figures"].items()
    }
    env = metrics["environment"]
    cfg = metrics["config"]
    scenarios = metrics["scenarios"]
    per_scenario = metrics["per_scenario"]
    ablation = metrics["ablation"]
    benign = metrics["benign"]
    ml = metrics["ml"]
    overhead = metrics["overhead"]

    lines: list[str] = []
    lines.append("# mini-edr evaluation results (S12)")
    lines.append("")
    lines.append(
        f"Generated by `eval/run.py` on {metrics['generated_at']} "
        f"(platform: {env['platform']}; Python {env['python']}; torch {env['torch']}, "
        f"CUDA available: {env['cuda_available']}"
        + (f", GPU: {env['gpu']}" if env.get("gpu") else "")
        + ")."
    )
    lines.append("")
    lines.append(
        "**All data is SYNTHETIC.** Streams come from `eval/simulator.py` using the curated "
        "command catalogs in `eval/catalogs/` (11 attack scenarios, 3 benign profiles); no "
        "command was executed. Every number below was produced by running the real detection "
        "pipeline (`backend.detection.pipeline.run_detection`) on throwaway SQLite databases."
    )
    lines.append("")

    # ---- Summary
    lines.append("## Summary")
    lines.append("")
    all_row = next(row for row in ablation if row["layers"] == ALL_COMBO_NAME)
    rule_chain_row = next(row for row in ablation if row["layers"] == "ioc+rules+chains")
    ml_row = next(row for row in ablation if row["layers"] == "ml")
    lines.append(
        f"- **Attack coverage (all layers):** {all_row['scenarios_detected']}/"
        f"{all_row['scenarios_total']} scenarios detected, mean session detection rate "
        f"{_fmt(all_row['mean_session_detection_rate'])}; without ML (IOC+rules+chains): "
        f"{rule_chain_row['scenarios_detected']}/{rule_chain_row['scenarios_total']} "
        f"scenarios, mean session detection rate {_fmt(rule_chain_row['mean_session_detection_rate'])}."
    )
    lines.append(
        f"- **Benign false positives:** {_fmt(all_row['benign_fp_incidents_per_hour'], 4)} "
        f"incidents/hour and {_fmt(all_row['benign_fp_signals_per_hour'], 4)} signals/hour on "
        f"{_fmt(all_row['benign_hours'], 2)} hours of benign-only activity with all layers "
        f"(ML alone: {_fmt(ml_row['benign_fp_incidents_per_hour'], 4)} incidents/hour, "
        f"{_fmt(ml_row['benign_fp_signals_per_hour'], 4)} signals/hour)."
    )
    for model, data in ml["models"].items():
        at_default = next(
            (row for row in data["thresholds"] if abs(row["threshold"] - cfg["ml_signal_min_score"]) < 1e-9),
            None,
        )
        lines.append(
            f"- **{model}:** ROC AUC {_fmt(data['roc_auc'], 4)} on {data['n_scored']} scored "
            f"events ({data['attack_events']} attack, {data['benign_events']} benign)"
            + (
                f"; at threshold {_fmt(at_default['threshold'])}: precision "
                f"{_fmt(at_default['precision'])}, recall {_fmt(at_default['recall'])}, benign "
                f"alert rate {_fmt(at_default['benign_alert_rate'], 4)}."
                if at_default is not None
                else "."
            )
        )
    lines.append(
        f"- **Backend overhead (all layers):** "
        f"{_fmt(next(row for row in overhead if row['layers'] == ALL_COMBO_NAME)['ms_per_event'])} ms/event "
        f"wall time, RSS delta "
        f"{_fmt(next(row for row in overhead if row['layers'] == ALL_COMBO_NAME)['rss_delta_mb'], 2)} MB "
        f"over {overhead[0]['events']} events."
    )
    lines.append("")

    # ---- Setup
    lines.append("## Setup and data")
    lines.append("")
    lines.append(
        _markdown_table(
            ["setting", "value"],
            [
                ["seed (simulator / training seed)", cfg["seed"]],
                ["attack sessions per scenario (per-scenario runs)", cfg["sessions_per_scenario"]],
                ["scenarios", ", ".join(scenarios)],
                ["benign-only streams", f"{len(cfg['benign_seeds'])} seeds x {cfg['benign_sessions_per_seed']} benign sessions = {all_row['benign_events']} events"],
                ["ML scoring stream", f"{ml['stream']['benign_sessions']} benign + {ml['stream']['attack_sessions']} attack sessions = {ml['stream']['events']} events"],
                ["ML threshold in config", cfg["ml_signal_min_score"]],
                ["ML models active", ", ".join(cfg["active_ml_models"])],
                ["ML advisory only (lone ML never raises an incident)", cfg["ml_can_raise_incident_alone"]],
                ["layer combinations (ablation)", ", ".join(row["layers"] for row in ablation)],
            ],
        )
    )
    lines.append("")
    lines.append("Active ML models (metadata from `models/<id>/metadata.json`):")
    lines.append("")
    model_rows = []
    for model_id, data in metrics["models"].items():
        metrics_data = data.get("metrics", {})
        model_rows.append(
            [
                model_id,
                data.get("algorithm"),
                (data.get("sha256") or "")[:16],
                _fmt(metrics_data.get("roc_auc"), 4),
                _fmt(metrics_data.get("attack_recall")),
                _fmt(metrics_data.get("precision")),
                _fmt(metrics_data.get("benign_alert_rate"), 4),
                _fmt(metrics_data.get("recommended_threshold"), 4),
            ]
        )
    lines.append(
        _markdown_table(
            [
                "model id",
                "algorithm",
                "sha256 (16)",
                "training ROC AUC",
                "training recall",
                "training precision",
                "training benign alert rate",
                "recommended threshold",
            ],
            model_rows,
        )
    )
    lines.append("")

    # ---- Per scenario (all layers)
    lines.append("## Per-scenario detection (all layers)")
    lines.append("")
    lines.append(
        "Each scenario was replayed alone ("
        f"{cfg['sessions_per_scenario']} sessions per scenario, different catalog variants) "
        "through IOC + rules + chains + ML on a fresh database. Time-to-detect is the time from "
        "the first event of a session to its first signal."
    )
    lines.append("")
    rows = []
    for scenario in scenarios:
        row = next(
            r
            for r in per_scenario
            if r["layers"] == ALL_COMBO_NAME and r["scenario"] == scenario
        )
        rows.append(
            [
                scenario,
                row["events"],
                f"{row['sessions_detected']}/{row['sessions']}",
                _fmt(row["session_detection_rate"]),
                _fmt(row["median_time_to_detect_s"]),
                row["signals"],
                row["incidents"],
                row["layers_fired"],
            ]
        )
    lines.append(
        _markdown_table(
            [
                "scenario",
                "events",
                "sessions detected",
                "session detection rate",
                "median time-to-detect (s)",
                "signals",
                "incidents",
                "layers fired (layer:rule_id)",
            ],
            rows,
        )
    )
    lines.append("")
    lines.append(f"![Per-scenario detection heatmap]({rel(figures['per_scenario'])})")
    lines.append("")

    # ---- Ablation
    lines.append("## Ablation: what each layer adds")
    lines.append("")
    lines.append(
        "Every layer combination was run on the same attack-only per-scenario streams and the "
        "same benign-only streams. `benign FP incidents/h` and `benign FP signals/h` come from "
        "benign-only streams, so any signal there is a false positive."
    )
    lines.append("")
    lines.append(
        _markdown_table(
            [
                "layers",
                "scenarios detected",
                "mean session detection rate",
                "attack signals",
                "benign events",
                "benign hours",
                "benign signals",
                "benign incidents",
                "benign FP signals/h",
                "benign FP incidents/h",
                "benign signals by layer",
            ],
            [
                [
                    row["layers"],
                    f"{row['scenarios_detected']}/{row['scenarios_total']}",
                    _fmt(row["mean_session_detection_rate"]),
                    row["attack_signals"],
                    row["benign_events"],
                    _fmt(row["benign_hours"], 2),
                    row["benign_signals"],
                    row["benign_incidents"],
                    _fmt(row["benign_fp_signals_per_hour"], 4),
                    _fmt(row["benign_fp_incidents_per_hour"], 4),
                    row["benign_signals_by_layer"],
                ]
                for row in ablation
            ],
        )
    )
    lines.append("")
    lines.append(
        "Per-scenario detection rate matrix (rows: scenario, columns: layers, value: "
        "fraction of sessions with at least one signal):"
    )
    lines.append("")
    combo_names = [name for name, _ in LAYER_COMBOS]
    matrix_rows = []
    for scenario in scenarios:
        row = [scenario]
        for combo in combo_names:
            match = next(
                r
                for r in per_scenario
                if r["layers"] == combo and r["scenario"] == scenario
            )
            row.append(_fmt(match["session_detection_rate"], 2))
        matrix_rows.append(row)
    lines.append(_markdown_table(["scenario", *combo_names], matrix_rows))
    lines.append("")
    lines.append(f"![Ablation]({rel(figures['ablation'])})")
    lines.append("")

    # ---- Benign details
    lines.append("## Benign-only streams (false positives)")
    lines.append("")
    lines.append(
        "Each row is one benign-only stream (no attack sessions) through one layer "
        "combination on a fresh database."
    )
    lines.append("")
    lines.append(
        _markdown_table(
            [
                "layers",
                "seed",
                "sessions",
                "events",
                "hours",
                "signals",
                "incidents",
                "signals by layer",
                "layers fired",
            ],
            [
                [
                    row["layers"],
                    row["seed"],
                    row["sessions"],
                    row["events"],
                    _fmt(row["hours"], 2),
                    row["signals"],
                    row["incidents"],
                    row["signals_by_layer"],
                    row["layers_fired"] or "-",
                ]
                for row in benign
            ],
        )
    )
    lines.append("")

    # ---- ML thresholds
    lines.append("## ML layer: precision / recall by threshold")
    lines.append("")
    lines.append(
        "Both models scored a mixed benign+attack stream with the detector threshold set to "
        "0.0, so every scored event was stored with its calibrated score. Each signal is "
        "attributed to the event that triggered it (last evidence event id). The combined row "
        "uses the maximum score per event across models."
    )
    lines.append("")
    lines.append(
        f"Stream: {ml['stream']['benign_sessions']} benign + {ml['stream']['attack_sessions']} "
        f"attack sessions, {ml['stream']['events']} events "
        f"({ml['stream']['benign_events']} benign, {ml['stream']['attack_events']} attack)."
    )
    lines.append("")
    for model, data in ml["models"].items():
        lines.append(
            f"**{model}** (ROC AUC {_fmt(data['roc_auc'], 4)}, {data['n_scored']} scored events: "
            f"{data['attack_events']} attack, {data['benign_events']} benign)"
        )
        lines.append("")
        lines.append(
            _markdown_table(
                ["threshold", "TP", "FP", "FN", "TN", "precision", "recall", "benign alert rate"],
                [
                    [
                        _fmt(row["threshold"]),
                        row["tp"],
                        row["fp"],
                        row["fn"],
                        row["tn"],
                        _fmt(row["precision"]),
                        _fmt(row["recall"]),
                        _fmt(row["benign_alert_rate"], 4),
                    ]
                    for row in data["thresholds"]
                ],
            )
        )
        lines.append("")
    lines.append(
        f"**any-ml-model** (max score per event; ROC AUC {_fmt(ml['combined']['roc_auc'], 4)}, "
        f"{ml['combined']['n_scored']} scored events)"
    )
    lines.append("")
    lines.append(
        _markdown_table(
            ["threshold", "TP", "FP", "FN", "TN", "precision", "recall", "benign alert rate"],
            [
                [
                    _fmt(row["threshold"]),
                    row["tp"],
                    row["fp"],
                    row["fn"],
                    row["tn"],
                    _fmt(row["precision"]),
                    _fmt(row["recall"]),
                    _fmt(row["benign_alert_rate"], 4),
                ]
                for row in ml["combined"]["thresholds"]
            ],
        )
    )
    lines.append("")
    lines.append(f"![ML ROC]({rel(figures['ml_roc'])})")
    lines.append("")
    lines.append(f"![ML precision-recall]({rel(figures['ml_pr'])})")
    lines.append("")
    lines.append(f"![ML thresholds]({rel(figures['ml_thresholds'])})")
    lines.append("")

    # ---- Overhead
    lines.append("## Backend overhead")
    lines.append("")
    lines.append(
        "Wall time, CPU time and RSS change of `run_detection` over one mixed stream "
        f"({overhead[0]['events']} events) per layer combination, measured in this Python "
        "process with `time.perf_counter` and `psutil.Process` after a warm-up run that loads "
        "the models."
    )
    lines.append("")
    lines.append(
        _markdown_table(
            [
                "layers",
                "events",
                "wall (s)",
                "ms/event",
                "CPU (s)",
                "CPU ms/event",
                "model load (s)",
                "RSS before (MB)",
                "RSS after (MB)",
                "RSS delta (MB)",
                "signals",
            ],
            [
                [
                    row["layers"],
                    row["events"],
                    _fmt(row["wall_seconds"], 4),
                    _fmt(row["ms_per_event"], 4),
                    _fmt(row["cpu_seconds"], 4),
                    _fmt(row["cpu_ms_per_event"], 4),
                    _fmt(row["model_load_seconds"], 4),
                    _fmt(row["rss_before_mb"], 2),
                    _fmt(row["rss_after_mb"], 2),
                    _fmt(row["rss_delta_mb"], 2),
                    row["signals"],
                ]
                for row in overhead
            ],
        )
    )
    lines.append("")
    lines.append(f"![Overhead]({rel(figures['overhead'])})")
    lines.append("")

    # ---- Notes
    lines.append("## Limitations and how to read this")
    lines.append("")
    lines.append(
        "- **Synthetic data.** The simulator samples curated shell commands and turns them "
        "into schema events; real kernels, auditd timing and user mistakes are not modeled. "
        "The numbers show that the pipeline and models work and how the layers compare, not "
        "real-world accuracy."
    )
    lines.append(
        "- **ML is advisory.** With `ml_can_raise_incident_alone: false` a lone ML signal is "
        "stored but never creates an incident, so ML false positives appear as signals, not "
        "incidents. Scenarios that only ML sees (e.g. A05 mass file change) therefore show "
        "signals from ML but no incident unless another layer joins."
    )
    lines.append(
        "- **Per-scenario runs are isolated.** Each scenario runs alone, so cross-scenario "
        "correlation is not part of this table; per-session detection and time-to-detect are."
    )
    lines.append(
        "- **Threshold sweep uses the trained models as-is.** The threshold only filters the "
        "calibrated score (`score >= threshold`); the ECDF calibrator itself comes from each "
        "model's benign validation split during training."
    )
    lines.append(
        "- **RSS delta** is process-wide and noisy on Windows/Python (allocator caching); it is "
        "a rough memory signal, not a per-layer attribution."
    )
    lines.append("")
    lines.append("## Reproduce")
    lines.append("")
    lines.append("```bash")
    lines.append("# 1. Train both models (models/ is gitignored; see config.yaml comments)")
    lines.append("python -m ml.train --synthetic --model iforest --id iforest-synth-v2 --seed 42 --benign-sessions 480 --attack-sessions 110")
    lines.append("python -m ml.train --synthetic --model seq --id seq-synth-v2 --seed 42 --epochs 25 --benign-sessions 480 --attack-sessions 110 --device auto")
    lines.append("# 2. Run the evaluation harness (writes docs/results/ and docs/RESULTS.md)")
    lines.append(f"python -m eval.run --seed {cfg['seed']} --sessions-per-scenario {cfg['sessions_per_scenario']} --benign-seeds {','.join(str(s) for s in cfg['benign_seeds'])} --benign-sessions {cfg['benign_sessions_per_seed']} --ml-benign-sessions {ml['stream']['benign_sessions']} --ml-attack-sessions {ml['stream']['attack_sessions']}")
    lines.append("# 3. Run the harness tests")
    lines.append("python -m pytest tests/test_eval.py -q")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Orchestration


def run_evaluation(
    *,
    out_dir: str | Path = DEFAULT_OUT,
    report_path: str | Path = DEFAULT_REPORT,
    config: dict[str, Any] | None = None,
    seed: int = 42,
    sessions_per_scenario: int = 2,
    benign_seeds: Sequence[int] = (101, 102, 103),
    benign_sessions_per_seed: int = 120,
    ml_benign_sessions: int = 120,
    ml_attack_sessions: int = 44,
    thresholds: Sequence[float] = DEFAULT_THRESHOLDS,
    make_plots: bool = True,
) -> dict[str, Any]:
    """Run all four evaluation parts, write artifacts and the markdown report."""
    cfg = dict(config) if config is not None else load_config()
    out = Path(out_dir)
    report = Path(report_path)
    figures_dir = out / "figures"
    out.mkdir(parents=True, exist_ok=True)
    if make_plots:
        figures_dir.mkdir(parents=True, exist_ok=True)

    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="edr_eval_") as tmp:
        work_dir = Path(tmp)
        per_scenario = evaluate_per_scenario(
            cfg, work_dir, seed=seed, sessions_per_scenario=sessions_per_scenario
        )
        benign = evaluate_benign(
            cfg,
            work_dir,
            seeds=list(benign_seeds),
            sessions_per_seed=benign_sessions_per_seed,
        )
        ml = evaluate_ml(
            cfg,
            work_dir,
            seed=seed,
            benign_sessions=ml_benign_sessions,
            attack_sessions=ml_attack_sessions,
            thresholds=list(thresholds),
        )
        overhead_items = generate_labeled_events(
            seed=seed,
            n_benign_sessions=ml_benign_sessions,
            n_attack_sessions=ml_attack_sessions,
        )
        overhead = evaluate_overhead(
            cfg, work_dir, events=events_only(overhead_items)
        )
    ablation = summarise_ablation(per_scenario, benign)
    elapsed = time.perf_counter() - started

    figures = {
        "per_scenario": figures_dir / "per_scenario.png",
        "ablation": figures_dir / "ablation.png",
        "ml_roc": figures_dir / "ml_roc.png",
        "ml_pr": figures_dir / "ml_pr.png",
        "ml_thresholds": figures_dir / "ml_thresholds.png",
        "overhead": figures_dir / "overhead.png",
    }

    metrics: dict[str, Any] = {
        "generated_at": _now_iso(),
        "harness": "eval/run.py",
        "elapsed_seconds": round(elapsed, 2),
        "environment": _environment(),
        "config": {
            "seed": seed,
            "sessions_per_scenario": sessions_per_scenario,
            "benign_seeds": list(benign_seeds),
            "benign_sessions_per_seed": benign_sessions_per_seed,
            "ml_benign_sessions": ml_benign_sessions,
            "ml_attack_sessions": ml_attack_sessions,
            "thresholds": list(thresholds),
            "ml_signal_min_score": float(cfg.get("ml_signal_min_score", 0.995)),
            "ml_can_raise_incident_alone": bool(cfg.get("ml_can_raise_incident_alone", False)),
            "active_ml_models": resolve_ml_models(cfg),
            "layer_combos": [name for name, _ in LAYER_COMBOS],
            "synthetic": True,
        },
        "models": _active_models(cfg),
        "scenarios": list(SCENARIO_ORDER),
        "per_scenario": per_scenario,
        "benign": benign,
        "ablation": ablation,
        "ml": ml,
        "overhead": overhead,
        "figures": {key: str(path.relative_to(out)) for key, path in figures.items()},
    }

    if make_plots:
        _plot_per_scenario(per_scenario, figures["per_scenario"])
        _plot_ablation(ablation, figures["ablation"])
        _plot_ml_curves(ml, figures["ml_roc"], figures["ml_pr"])
        _plot_ml_thresholds(ml, figures["ml_thresholds"])
        _plot_overhead(overhead, figures["overhead"])

    _write_csv(out / "per_scenario.csv", per_scenario)
    _write_csv(out / "ablation.csv", ablation)
    _write_csv(out / "benign_fp.csv", benign)
    _write_csv(out / "ml_thresholds.csv", ml_threshold_csv_rows(ml))
    _write_csv(out / "ml_curves.csv", ml_curve_csv_rows(ml))
    _write_csv(out / "overhead.csv", overhead)
    (out / "metrics.json").write_text(
        json.dumps(metrics, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(
        render_results_markdown(metrics, report_path=report, out_dir=out),
        encoding="utf-8",
    )
    return metrics


def _parse_seeds(raw: str) -> list[int]:
    seeds = [int(part.strip()) for part in raw.split(",") if part.strip()]
    if not seeds:
        raise argparse.ArgumentTypeError("at least one seed is required")
    return seeds


def _parse_thresholds(raw: str) -> list[float]:
    values = [float(part.strip()) for part in raw.split(",") if part.strip()]
    if not values or any(not 0.0 <= value <= 1.0 for value in values):
        raise argparse.ArgumentTypeError("thresholds must be numbers in [0, 1]")
    return values


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the mini-edr evaluation harness on synthetic streams"
    )
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="artifact directory")
    parser.add_argument(
        "--report", type=Path, default=DEFAULT_REPORT, help="generated markdown report"
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--sessions-per-scenario", type=int, default=2)
    parser.add_argument("--benign-seeds", type=_parse_seeds, default=[101, 102, 103])
    parser.add_argument("--benign-sessions", type=int, default=120)
    parser.add_argument("--ml-benign-sessions", type=int, default=120)
    parser.add_argument("--ml-attack-sessions", type=int, default=44)
    parser.add_argument(
        "--thresholds",
        type=_parse_thresholds,
        default=list(DEFAULT_THRESHOLDS),
        help="comma-separated thresholds for the ML sweep",
    )
    parser.add_argument(
        "--no-plots", action="store_true", help="skip PNG figure generation"
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="small streams for a fast smoke run (used by tests/demos)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    if args.quick:
        args.sessions_per_scenario = 1
        args.benign_seeds = [101]
        args.benign_sessions = 30
        args.ml_benign_sessions = 40
        args.ml_attack_sessions = 22
    metrics = run_evaluation(
        out_dir=args.out,
        report_path=args.report,
        seed=args.seed,
        sessions_per_scenario=args.sessions_per_scenario,
        benign_seeds=args.benign_seeds,
        benign_sessions_per_seed=args.benign_sessions,
        ml_benign_sessions=args.ml_benign_sessions,
        ml_attack_sessions=args.ml_attack_sessions,
        thresholds=args.thresholds,
        make_plots=not args.no_plots,
    )
    print(
        f"evaluation done in {metrics['elapsed_seconds']}s: "
        f"{len(metrics['per_scenario'])} per-scenario rows, "
        f"{len(metrics['ablation'])} ablation rows, "
        f"{len(metrics['benign'])} benign rows, "
        f"{len(metrics['overhead'])} overhead rows"
    )
    print(f"artifacts: {args.out}")
    print(f"report: {args.report}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
