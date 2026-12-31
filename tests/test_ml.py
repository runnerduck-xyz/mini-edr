"""ML layer tests: calibration, training both models, reload, detector, latency."""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path
from typing import Any

import pytest
import torch

from agent.config import load_config
from agent.schema import new_event
from backend.correlation import engine
from backend.correlation.tree import DEFAULT_STOP_SET, tree_root_for_enriched
from backend.detection.ml import MLDetector
from backend.detection.pipeline import (
    clear_detector_cache,
    create_ml_detector,
    create_ml_detectors,
    get_ml_detectors,
    run_detection,
)
from backend.detection.store import query_signals
from backend.storage import db
from eval.simulator import events_only, generate_labeled_events
from ml import train as train_module
from ml.benchmark import benchmark_sequence_device
from ml.calibration import ECDFCalibrator
from ml.export_dataset import export_dataset
from ml.features import EXEC_FEATURE_NAMES, enrich_events_in_memory
from ml.models import (
    IForestModel,
    SequenceModelBundle,
    load_model,
    sha256_file,
)
from ml.seq import build_vocab, encode_tokens, resolve_device
from ml.train import split_by_process_tree, train_model


def _check_monotonic(values: list[float]) -> None:
    assert values == sorted(values)


def test_ecdf_calibration_monotonic_and_bounded() -> None:
    calibrator = ECDFCalibrator([0.1, 0.5, 0.5, 1.0])
    raw = [-2.0, 0.0, 0.1, 0.4, 0.5, 0.75, 1.0, 5.0]
    mapped = [calibrator.transform(value) for value in raw]
    assert mapped == [0.0, 0.0, 0.25, 0.25, 0.75, 0.75, 1.0, 1.0]
    _check_monotonic(mapped)
    assert all(0.0 <= value <= 1.0 for value in mapped)
    empty = ECDFCalibrator([])
    assert empty.transform(1.0) == 0.0
    roundtrip = ECDFCalibrator.from_dict(calibrator.to_dict())
    assert roundtrip.transform(0.5) == calibrator.transform(0.5)


@pytest.fixture(scope="module")
def trained(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    root = tmp_path_factory.mktemp("ml")
    models_dir = root / "models"
    registry = root / "registry.json"
    iforest = train_model(
        model="iforest",
        synthetic=True,
        model_id="iforest-t",
        seed=7,
        models_dir=models_dir,
        registry_path=registry,
        n_benign_sessions=10,
        n_attack_sessions=16,
    )
    seq = train_model(
        model="seq",
        synthetic=True,
        model_id="seq-t",
        seed=7,
        epochs=3,
        models_dir=models_dir,
        registry_path=registry,
        n_benign_sessions=10,
        n_attack_sessions=16,
    )
    return {
        "root": root,
        "models_dir": models_dir,
        "registry": registry,
        "iforest": iforest,
        "seq": seq,
    }


def test_iforest_training_saves_metadata_registry_and_reloads(trained: dict[str, Any]) -> None:
    models_dir: Path = trained["models_dir"]
    metadata = trained["iforest"]
    directory = models_dir / "iforest-t"
    assert (directory / "metadata.json").exists()
    artifact = directory / metadata["artifact"]
    assert artifact.exists()
    assert metadata["kind"] == "iforest"
    assert metadata["data_id"] == "synthetic"
    assert metadata["synthetic"] is True
    assert metadata["features"] == EXEC_FEATURE_NAMES
    assert metadata["threshold"] == 0.995
    assert metadata["date"]
    assert set(metadata["benign_alert_rates"]) == {"0.9", "0.99", "0.995", "0.999"}
    assert metadata["recommended_threshold"] is not None
    assert 0.0 <= metadata["recommended_threshold"] <= 1.0
    assert "benign_signal_rate_per_1000" in metadata["metrics"]
    assert metadata["device"] == "cpu"
    assert metadata["torch_version"]
    assert "torch_cuda_version" in metadata
    assert metadata["sha256"] == sha256_file(artifact)
    assert "train_events" in metadata["params"]
    for key in ("n_scored", "benign_alert_rate", "roc_auc", "attack_recall", "precision"):
        assert key in metadata["metrics"]
    assert metadata["metrics"]["scoring_latency_ms_mean"] >= 0
    assert metadata["metrics"]["scoring_latency_ms_p95"] >= 0

    registry = json.loads(trained["registry"].read_text())
    assert {item["id"] for item in registry["models"]} == {"iforest-t", "seq-t"}
    entry = next(item for item in registry["models"] if item["id"] == "iforest-t")
    assert entry["sha256"] == metadata["sha256"]
    assert entry["trained_on"] == "synthetic"

    loaded, loaded_meta = load_model("iforest-t", models_dir=models_dir)
    assert isinstance(loaded, IForestModel)
    assert loaded_meta["sha256"] == metadata["sha256"]

    # Reload gives the same score as the detector's loaded model.
    items = generate_labeled_events(seed=7, n_benign_sessions=1, n_attack_sessions=3)
    enriched = enrich_events_in_memory(events_only(items))
    target = next(e for e in enriched if e.event.type == "process_exec")
    detector = MLDetector("iforest-t", threshold=0.0, models_dir=models_dir)
    assert detector.bundle.score(target) == pytest.approx(loaded.score(target))
    assert 0.0 <= detector.bundle.score(target) <= 1.0


def test_seq_training_saves_metadata_and_reloads_identically(trained: dict[str, Any]) -> None:
    models_dir: Path = trained["models_dir"]
    metadata = trained["seq"]
    directory = models_dir / "seq-t"
    artifact = directory / metadata["artifact"]
    assert artifact.exists()
    assert metadata["kind"] == "seq"
    assert metadata["algorithm"] == "lstm-next-token"
    assert metadata["sha256"] == sha256_file(artifact)
    assert metadata["vocab_size"] >= 3
    assert metadata["params"]["window"] == 32
    assert metadata["device"] in ("cpu", "cuda", "cuda:0")
    assert metadata["torch_version"]
    assert "torch_cuda_version" in metadata
    assert "roc_auc" in metadata["metrics"]
    assert metadata["metrics"]["n_scored"] > 0
    assert set(metadata["benign_alert_rates"]) == {"0.9", "0.99", "0.995", "0.999"}
    assert metadata["recommended_threshold"] is not None
    assert "attack_signal_rate_per_1000" in metadata["metrics"]

    loaded, _ = load_model("seq-t", models_dir=models_dir)
    assert isinstance(loaded, SequenceModelBundle)
    detector = MLDetector("seq-t", threshold=0.0, models_dir=models_dir)
    items = generate_labeled_events(seed=11, n_benign_sessions=1, n_attack_sessions=2)
    enriched = enrich_events_in_memory(events_only(items))
    first = detector.evaluate_batch(enriched)
    second = MLDetector("seq-t", threshold=0.0, models_dir=models_dir).evaluate_batch(enriched)
    assert first
    assert [s.score for s in first] == [s.score for s in second]
    assert all(s.layer == "ml" and s.rule_id == "ML-seq" for s in first)
    assert all(0.0 <= s.score <= 1.0 for s in first)
    assert all(s.evidence_event_ids for s in first)

    # Unknown tokens map to <unk> instead of crashing.
    vocab = build_vocab([["bash", "ls", "curl"]])
    assert encode_tokens(["bash", "never-seen"], vocab)[1] == 1
    assert vocab[0] == "<pad>" and vocab[1] == "<unk>"


def test_sequence_detector_window_and_tree_state(trained: dict[str, Any]) -> None:
    models_dir: Path = trained["models_dir"]
    root = new_event(
        "h1",
        "process_exec",
        ts="2026-01-05T09:00:00.000Z",
        source="auditd",
        process={
            "pid": 50,
            "ppid": 812,
            "start_time": 50.0,
            "exe": "/bin/bash",
            "cmdline": "bash",
            "user": "alice",
            "parent_exe": "/usr/sbin/sshd",
        },
    )
    events = [root] + [
        new_event(
            "h1",
            "process_exec",
            ts=f"2026-01-05T09:00:0{second}.000Z",
            source="auditd",
            process={
                "pid": 100 + second,
                "ppid": 50,
                "start_time": 100.0 + second,
                "exe": "/usr/bin/ls",
                "cmdline": "ls",
                "user": "alice",
                "parent_exe": "/bin/bash",
            },
        )
        for second in range(1, 4)
    ]
    enriched = enrich_events_in_memory(events)
    detector = MLDetector("seq-t", threshold=0.0, models_dir=models_dir)
    signals = [detector.evaluate(item) for item in enriched]
    # First event in a tree has no history, later events get a score.
    assert signals[0] == []
    assert all(len(one) == 1 for one in signals[1:])
    evidence = signals[-1][0].evidence_event_ids
    assert evidence[-1] == events[-1].event_id
    assert len(evidence) <= 4
    assert detector._histories  # window state exists per (host, tree root)
    detector.reset()
    assert detector._histories == {}


def test_evaluate_batch_matches_single_event_evaluation(trained: dict[str, Any]) -> None:
    models_dir: Path = trained["models_dir"]
    items = generate_labeled_events(seed=5, n_benign_sessions=2, n_attack_sessions=4)
    enriched = enrich_events_in_memory(events_only(items))
    for model_id in ("iforest-t", "seq-t"):
        batch = MLDetector(model_id, threshold=0.0, models_dir=models_dir).evaluate_batch(
            enriched
        )
        single_detector = MLDetector(model_id, threshold=0.0, models_dir=models_dir)
        single = []
        for item in enriched:
            single.extend(single_detector.evaluate(item))
        assert [signal.model_dump() for signal in batch] == [
            signal.model_dump() for signal in single
        ]
        # Partial batches (the pipeline may call with a subset) behave the same way.
        subset = enriched[: len(enriched) // 2]
        subset_batch = MLDetector(
            model_id, threshold=0.0, models_dir=models_dir
        ).evaluate_batch(subset)
        subset_detector = MLDetector(model_id, threshold=0.0, models_dir=models_dir)
        subset_single = []
        for item in subset:
            subset_single.extend(subset_detector.evaluate(item))
        assert [s.model_dump() for s in subset_batch] == [
            s.model_dump() for s in subset_single
        ]


def test_iforest_detector_emits_signals_and_measures_latency(trained: dict[str, Any]) -> None:
    models_dir: Path = trained["models_dir"]
    items = generate_labeled_events(seed=5, n_benign_sessions=2, n_attack_sessions=4)
    enriched = enrich_events_in_memory(events_only(items))
    execs = [e for e in enriched if e.event.type == "process_exec"][:25]

    detector = MLDetector("iforest-t", threshold=0.0, models_dir=models_dir)
    start = time.perf_counter()
    emitted = []
    for item in execs:
        emitted.extend(detector.evaluate(item))
    elapsed = time.perf_counter() - start
    mean_ms = (elapsed / max(1, len(execs))) * 1000.0
    assert len(emitted) == len(execs)
    assert all(s.layer == "ml" and s.rule_id == "ML-iforest" for s in emitted)
    assert all(0.0 <= s.score <= 1.0 for s in emitted)
    assert mean_ms < 500.0  # generous bound; typical is a few ms
    print(f"iforest scoring latency: {mean_ms:.3f} ms/event")

    # Non-exec events are ignored by the exec-feature model.
    net_event = next(e for e in enriched if e.event.type == "net_connect")
    assert detector.evaluate(net_event) == []

    strict = MLDetector("iforest-t", threshold=1.01, models_dir=models_dir)
    assert all(strict.evaluate(item) == [] for item in execs[:10])


def test_pipeline_applies_ml_detector_and_stores_ml_signals(
    trained: dict[str, Any], tmp_path: Path
) -> None:
    models_dir: Path = trained["models_dir"]
    db_file = tmp_path / "events.db"
    db.init_db(db_file)
    items = generate_labeled_events(seed=2, n_benign_sessions=0, n_attack_sessions=3)
    events = events_only(items)
    payload_event = next(
        event
        for event in events
        if event.type == "process_exec"
        and event.process is not None
        and event.process.exe.startswith(("/tmp/", "/var/tmp/", "/dev/shm/"))
    )
    db.insert_events([payload_event], db_file)
    detector = MLDetector("iforest-t", threshold=0.0, models_dir=models_dir)
    result = run_detection(
        [payload_event],
        db_path=db_file,
        detectors=[],
        ml_detector=detector,
        config={"tree_stop_set": ["systemd", "sshd"]},
    )
    assert result["signals"] == 1
    stored = query_signals(layer="ml", db_path=db_file)
    assert len(stored) == 1
    assert stored[0]["rule_id"] == "ML-iforest"
    assert stored[0]["score"] >= 0.8  # temp-dir payload exec is unseen in benign data


def test_train_on_exported_dataset(tmp_path: Path) -> None:
    items = generate_labeled_events(seed=3, n_benign_sessions=5, n_attack_sessions=0)
    events = events_only(items)[:80]
    db_file = tmp_path / "events.db"
    db.init_db(db_file)
    db.insert_events(events, db_file)
    datasets_dir = tmp_path / "datasets"
    registry = tmp_path / "registry.json"
    exported = export_dataset(
        dataset_id="ds-small",
        host=events[0].host,
        db_path=db_file,
        datasets_dir=datasets_dir,
        registry_path=registry,
        description="small synthetic export",
    )
    assert exported["counts"]["total"] == len(events)

    metadata = train_model(
        model="iforest",
        dataset_id="ds-small",
        synthetic=False,
        models_dir=tmp_path / "models",
        registry_path=registry,
        datasets_dir=datasets_dir,
    )
    assert metadata["data_id"] == "ds-small"
    assert metadata["synthetic"] is False
    assert metadata["metrics"]["n_scored"] > 0
    assert metadata["metrics"]["benign_alert_rate"] is not None
    assert "attack_recall" not in metadata["metrics"]
    saved = tmp_path / "models" / metadata["id"] / "metadata.json"
    assert json.loads(saved.read_text())["sha256"] == metadata["sha256"]


def test_benign_split_is_by_process_tree_without_leakage() -> None:
    items = generate_labeled_events(seed=7, n_benign_sessions=10, n_attack_sessions=0)
    enriched = enrich_events_in_memory(events_only(items))
    train, calib, test = split_by_process_tree(enriched)
    assert train and calib and test
    assert len(train) + len(calib) + len(test) == len(enriched)

    def roots(rows: list[Any]) -> set[str]:
        return {tree_root_for_enriched(item) for item in rows}

    train_roots, calib_roots, test_roots = roots(train), roots(calib), roots(test)
    assert train_roots.isdisjoint(calib_roots)
    assert train_roots.isdisjoint(test_roots)
    assert calib_roots.isdisjoint(test_roots)


def test_session_split_keeps_sshd_with_its_shell_and_shuffles_by_seed() -> None:
    from ml.train import _session_groups

    items = generate_labeled_events(seed=7, n_benign_sessions=10, n_attack_sessions=0)
    enriched = enrich_events_in_memory(events_only(items))
    groups = _session_groups(sorted(enriched, key=lambda e: e.event.ts), DEFAULT_STOP_SET)
    # One unit per login session: the sshd daemon exec stays with the shell it spawned.
    assert len(groups) == 10
    for events in groups.values():
        exes = [e.event.process.exe for e in events if e.event.process is not None]
        assert exes.count("/usr/sbin/sshd") == 1
        assert "/bin/bash" in exes
        timestamps = [e.event.ts for e in events]
        assert timestamps == sorted(timestamps)

    train_a, calib_a, test_a = split_by_process_tree(enriched, seed=0)
    train_b, calib_b, test_b = split_by_process_tree(enriched, seed=1)
    assert [e.event.event_id for e in test_a] != [e.event.event_id for e in test_b]
    assert [e.event.event_id for e in train_b] != [e.event.event_id for e in train_a]
    assert calib_b and test_b
    # Deterministic for a fixed seed.
    train_c, _, _ = split_by_process_tree(enriched, seed=0)
    assert [e.event.event_id for e in train_a] == [e.event.event_id for e in train_c]
    # Each split contains whole session trees (bash present), never only daemon events.
    for split in (train_a, calib_a, test_a):
        assert any(e.event.process and e.event.process.exe == "/bin/bash" for e in split)


def test_default_config_benign_stream_has_no_ml_only_incidents_and_attack_corroborated(
    trained: dict[str, Any], tmp_path: Path
) -> None:
    config = load_config()
    assert config["ml_signal_min_score"] == 0.995
    assert config["ml_can_raise_incident_alone"] is False
    models_dir: Path = trained["models_dir"]

    for model_id in ("iforest-t", "seq-t"):
        for stream, benign_sessions, attack_sessions in (
            ("benign", 8, 0),
            ("attack", 0, 8),
        ):
            clear_detector_cache()
            items = generate_labeled_events(
                seed=19,
                n_benign_sessions=benign_sessions,
                n_attack_sessions=attack_sessions,
            )
            db_file = tmp_path / f"{model_id}-{stream}.db"
            db.init_db(db_file)
            cfg = {
                **config,
                "ml_model": "",
                "ml_models": [model_id],
                "models_dir": str(models_dir),
                "registry_path": str(trained["registry"]),
                "db_path": str(db_file),
            }
            run_detection(events_only(items), db_path=db_file, config=cfg)
            incidents = engine.list_incidents(db_path=db_file)
            layer_sets = [
                {signal["layer"] for signal in incident["signals"]}
                for incident in incidents
            ]
            ml_signals = query_signals(layer="ml", db_path=db_file)
            if stream == "benign":
                # A lone ML signal may be stored, but it never raises/joins an incident alone.
                assert all(layers != {"ml"} for layers in layer_sets)
                assert all(signal["incident_id"] is None for signal in ml_signals)
            else:
                assert incidents
                assert all(layers & {"rule", "chain", "ioc"} for layers in layer_sets)
            # Whenever an ML signal is attached to an incident, that incident has a
            # corroborating rule/chain/IOC layer (default ml_can_raise_incident_alone=false).
            for signal in ml_signals:
                if signal["incident_id"] is None:
                    continue
                incident = engine.get_incident(signal["incident_id"], db_path=db_file)
                assert incident is not None
                incident_layers = {item["layer"] for item in incident["signals"]}
                assert incident_layers & {"rule", "chain", "ioc"}


def test_train_cli_prints_synthetic_signal_rates(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    dummy = {
        "id": "seq-dummy",
        "algorithm": "lstm-next-token",
        "data_id": "synthetic",
        "sha256": "abc",
        "threshold": 0.995,
        "synthetic": True,
        "metrics": {
            "benign_signal_rate_per_1000": 0.0,
            "attack_signal_rate_per_1000": 500.0,
        },
    }
    monkeypatch.setattr(train_module, "train_model", lambda **_: dummy)
    assert train_module.main(["--synthetic", "--model", "seq", "--id", "seq-dummy"]) == 0
    out = capsys.readouterr().out
    assert "signal rate per 1000 events @ threshold 0.995" in out
    assert "benign=0.0 attack=500.0" in out


def test_ml_layer_disabled_by_default() -> None:
    assert create_ml_detector({"ml_model": ""}) is None
    assert create_ml_detector({}) is None
    assert create_ml_detector({"ml_model": "", "ml_models": []}) is None
    assert create_ml_detectors({"ml_model": "", "ml_models": []}) == []
    assert create_ml_detectors({}) == []


def test_ml_detectors_one_per_configured_model(
    trained: dict[str, Any], tmp_path: Path
) -> None:
    models_dir: Path = trained["models_dir"]
    base = {
        "models_dir": str(models_dir),
        "registry_path": str(trained["registry"]),
        "ml_signal_min_score": 0.5,
    }
    clear_detector_cache()
    fresh = create_ml_detectors({**base, "ml_models": ["iforest-t", "seq-t"]})
    assert [d.kind for d in fresh] == ["iforest", "seq"]
    assert [d.model_id for d in fresh] == ["iforest-t", "seq-t"]
    # Legacy single key still works and dedupes against the list.
    legacy = create_ml_detectors({**base, "ml_model": "seq-t"})
    assert [d.kind for d in legacy] == ["seq"]
    both = create_ml_detectors(
        {**base, "ml_model": "iforest-t", "ml_models": ["iforest-t", "seq-t"]}
    )
    assert [d.kind for d in both] == ["iforest", "seq"]
    # Persistent detectors are cached per database and model.
    cached = get_ml_detectors(
        {**base, "ml_models": ["iforest-t", "seq-t"]}, tmp_path / "cache.db"
    )
    assert cached == get_ml_detectors(
        {**base, "ml_models": ["iforest-t", "seq-t"]}, tmp_path / "cache.db"
    )
    assert len(cached) == 2


def test_pipeline_runs_both_ml_models_on_the_same_batch(
    trained: dict[str, Any], tmp_path: Path
) -> None:
    db_file = tmp_path / "multi.db"
    db.init_db(db_file)
    items = generate_labeled_events(seed=2, n_benign_sessions=1, n_attack_sessions=2)
    events = events_only(items)
    db.insert_events(events, db_file)
    clear_detector_cache()
    cfg = {
        **load_config(),
        "ml_model": "",
        "ml_models": ["iforest-t", "seq-t"],
        "ml_signal_min_score": 0.0,
        "models_dir": str(trained["models_dir"]),
        "registry_path": str(trained["registry"]),
        "db_path": str(db_file),
    }
    run_detection(
        events,
        db_path=db_file,
        detectors=[],
        config=cfg,
        ml_detectors=get_ml_detectors(cfg, db_file),
    )
    ml_signals = query_signals(layer="ml", db_path=db_file)
    assert {signal["rule_id"] for signal in ml_signals} == {"ML-iforest", "ML-seq"}


def test_resolve_device_choices() -> None:
    assert resolve_device("cpu").type == "cpu"
    assert resolve_device("auto").type in ("cpu", "cuda")
    with pytest.raises(ValueError):
        resolve_device("tpu")
    if not __import__("torch").cuda.is_available():
        with pytest.raises(RuntimeError):
            resolve_device("cuda")


def test_train_seq_device_cpu_records_metadata(tmp_path: Path) -> None:
    metadata = train_model(
        model="seq",
        synthetic=True,
        model_id="seq-cpu",
        seed=7,
        epochs=1,
        device="cpu",
        models_dir=tmp_path / "models",
        registry_path=tmp_path / "registry.json",
        n_benign_sessions=4,
        n_attack_sessions=4,
    )
    assert metadata["device"] == "cpu"
    assert metadata["torch_version"]
    assert "torch_cuda_version" in metadata
    assert metadata["cuda_available"] in (True, False)


def test_benchmark_sequence_cpu_reports_wall_time() -> None:
    sequences = [["bash", "ls", "curl", "bash"], ["bash", "cat", "rm"]]
    result = benchmark_sequence_device(sequences, device="cpu", epochs=1, seed=0)
    assert result["device"] == "cpu"
    assert result["device_name"] == "cpu"
    assert result["train_and_score_wall_seconds"] > 0
    assert result["max_memory_allocated_bytes"] is None
    assert result["n_scores"] > 0


@pytest.mark.gpu
@pytest.mark.skipif(
    not __import__("torch").cuda.is_available(), reason="CUDA not available"
)
def test_gpu_training_and_benchmark(tmp_path: Path) -> None:
    metadata = train_model(
        model="seq",
        synthetic=True,
        model_id="seq-gpu",
        seed=7,
        epochs=1,
        device="cuda",
        models_dir=tmp_path / "models",
        registry_path=tmp_path / "registry.json",
        n_benign_sessions=4,
        n_attack_sessions=4,
    )
    assert metadata["device"].startswith("cuda")
    assert metadata["cuda_available"] is True
    assert metadata["torch_cuda_version"]
    result = benchmark_sequence_device(
        [["bash", "ls", "curl", "bash"]], device="cuda", epochs=1, seed=0
    )
    assert result["device"].startswith("cuda")
    assert result["max_memory_allocated_bytes"] is not None
    assert result["max_memory_allocated_bytes"] > 0


def test_cpu_requirements_is_documented_fallback() -> None:
    root = Path(__file__).resolve().parent.parent
    cuda_lines = (root / "requirements.txt").read_text().splitlines()
    cpu_lines = (root / "requirements-cpu.txt").read_text().splitlines()
    assert "--extra-index-url https://download.pytorch.org/whl/cu126" in cuda_lines
    assert "--extra-index-url https://download.pytorch.org/whl/cpu" in cpu_lines
    assert "torch==2.14.1+cu126" in cuda_lines
    assert "torch==2.14.1+cpu" in cpu_lines
    # Every other pin must stay identical between the CUDA and CPU installs.
    def common(lines: list[str]) -> list[str]:
        ignored = ("--extra-index-url", "torch==", "#")
        return [ln for ln in lines if ln and not ln.startswith(ignored)]
    assert common(cuda_lines) == common(cpu_lines)


def test_sequence_model_artifact_is_state_dict_plus_json_config(
    trained: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    models_dir: Path = trained["models_dir"]
    directory = models_dir / "seq-t"
    artifact = directory / "model.pt"
    config = json.loads((directory / "config.json").read_text())
    assert config["kind"] == "seq"
    assert config["model_config"]["vocab_size"] == len(config["vocab"])
    state = torch.load(artifact, map_location="cpu", weights_only=True)
    assert isinstance(state, dict) and state
    assert all(isinstance(value, torch.Tensor) for value in state.values())

    seen: dict[str, Any] = {}
    original = torch.load

    def spy(*args: Any, **kwargs: Any) -> Any:
        seen.update(kwargs)
        return original(*args, **kwargs)

    monkeypatch.setattr(torch, "load", spy)
    bundle, _ = load_model("seq-t", models_dir=models_dir)
    assert isinstance(bundle, SequenceModelBundle)
    assert seen.get("weights_only") is True


def _copy_trained(trained: dict[str, Any], tmp_path: Path, model_id: str) -> tuple[Path, Path]:
    models_dir = tmp_path / "models"
    shutil.copytree(Path(trained["models_dir"]) / model_id, models_dir / model_id)
    registry = tmp_path / "registry.json"
    shutil.copy2(trained["registry"], registry)
    return models_dir, registry


@pytest.mark.parametrize("model_id", ["iforest-t", "seq-t"])
def test_load_model_refuses_tampered_artifact_and_registry_mismatch(
    trained: dict[str, Any], tmp_path: Path, model_id: str
) -> None:
    models_dir, registry = _copy_trained(trained, tmp_path, model_id)
    directory = models_dir / model_id
    metadata = json.loads((directory / "metadata.json").read_text())
    artifact = directory / metadata["artifact"]

    tampered = bytearray(artifact.read_bytes())
    tampered[-1] ^= 0xFF
    artifact.write_bytes(bytes(tampered))
    os.chmod(artifact, 0o644)
    with pytest.raises(ValueError, match="sha256 mismatch"):
        load_model(model_id, models_dir=models_dir, registry_path=registry)

    # Even if metadata.json is tampered to match the new file, the registry catches it.
    new_sha = sha256_file(artifact)
    metadata["sha256"] = new_sha
    (directory / "metadata.json").write_text(json.dumps(metadata))
    os.chmod(directory / "metadata.json", 0o644)
    with pytest.raises(ValueError, match="registry"):
        load_model(model_id, models_dir=models_dir, registry_path=registry)


@pytest.mark.skipif(
    os.name != "posix",
    reason="Windows has no POSIX group/world mode bits; NTFS ACLs govern access there",
)
@pytest.mark.parametrize("model_id", ["iforest-t", "seq-t"])
def test_load_model_refuses_group_or_world_writable_files(
    trained: dict[str, Any], tmp_path: Path, model_id: str
) -> None:
    models_dir, registry = _copy_trained(trained, tmp_path, model_id)
    directory = models_dir / model_id
    metadata = json.loads((directory / "metadata.json").read_text())
    artifact = directory / metadata["artifact"]
    for mode in (0o664, 0o646):
        os.chmod(artifact, mode)
        with pytest.raises(ValueError, match="group/world-writable"):
            load_model(model_id, models_dir=models_dir, registry_path=registry)
    os.chmod(artifact, 0o644)

    os.chmod(directory / "metadata.json", 0o666)
    with pytest.raises(ValueError, match="group/world-writable"):
        load_model(model_id, models_dir=models_dir, registry_path=registry)
