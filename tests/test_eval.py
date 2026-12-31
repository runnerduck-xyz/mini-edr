"""S12 evaluation harness tests: runs end to end on small synthetic streams."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from eval.run import (
    ALL_COMBO_NAME,
    LAYER_COMBOS,
    SCENARIO_ORDER,
    _build_layers,
    build_parser,
    evaluate_per_scenario,
    run_evaluation,
    split_sessions,
)
from eval.simulator import ATTACK_SCENARIOS, generate_labeled_events


def test_split_sessions_keeps_sshd_bash_and_commands_together() -> None:
    items = generate_labeled_events(seed=42, n_benign_sessions=0, n_attack_sessions=11)
    scenario = [item for item in items if item.scenario == "A04_download_exec_connect"]
    sessions = split_sessions(scenario)
    assert len(sessions) == 1
    first = sessions[0][0].event
    assert first.type == "process_exec" and first.process is not None
    assert first.process.exe == "/usr/sbin/sshd"
    assert any(
        item.event.type == "process_exec"
        and item.event.process is not None
        and item.event.process.exe == "/bin/bash"
        for item in sessions[0]
    )


def test_parser_defaults() -> None:
    args = build_parser().parse_args([])
    assert args.seed == 42
    assert args.sessions_per_scenario == 2
    assert args.benign_seeds == [101, 102, 103]
    assert args.benign_sessions == 120
    assert args.ml_benign_sessions == 120
    assert args.ml_attack_sessions == 44
    quick = build_parser().parse_args(["--quick"])
    assert quick.quick is True
    assert [name for name, _ in LAYER_COMBOS][-1] == ALL_COMBO_NAME
    assert len(SCENARIO_ORDER) == len(ATTACK_SCENARIOS) == 11


def test_build_layers_selects_real_detectors() -> None:
    from agent.config import load_config

    cfg = load_config()
    stateless, chain, ml_detectors = _build_layers(cfg, ("ioc", "rule", "chain", "ml"))
    assert {det.layer for det in stateless} == {"ioc", "rule"}
    assert chain is not None and chain.layer == "chain"
    assert ml_detectors and all(det.layer == "ml" for det in ml_detectors)

    only_rules, no_chain, no_ml = _build_layers(cfg, ("rule",))
    assert [det.layer for det in only_rules] == ["rule"]
    assert no_chain is None and no_ml == []


def test_per_scenario_rules_and_ml_cover_expected_scenarios(tmp_path: Path) -> None:
    from agent.config import load_config

    cfg = load_config()
    rows = evaluate_per_scenario(cfg, tmp_path, seed=42, sessions_per_scenario=1)
    assert len(rows) == len(LAYER_COMBOS) * len(ATTACK_SCENARIOS)
    by_combo: dict[str, dict[str, dict]] = {}
    for row in rows:
        by_combo.setdefault(row["layers"], {})[row["scenario"]] = row

    rules = by_combo["rules"]
    for scenario in (
        "A01_reverse_shell",
        "A02_cron_persistence",
        "A03_authorized_keys",
        "A04_download_exec_connect",
        "A06_recon_burst",
        "A07_shadow_read",
        "A08_base64_exec",
        "A09_history_tampering",
        "A10_slow_and_low",
        "A11_evasion",
    ):
        assert rules[scenario]["detected"] is True, scenario
        assert rules[scenario]["layers_fired"].startswith("rule:"), scenario
    # A05 mass file change has no rule/chain by design; only ML sees it.
    assert rules["A05_mass_file_change"]["detected"] is False
    assert by_combo["chains"]["A05_mass_file_change"]["detected"] is False
    assert by_combo["ml"]["A05_mass_file_change"]["detected"] is True
    # The all-layers combo detects every scenario at threshold 0.995.
    assert all(row["detected"] for row in by_combo[ALL_COMBO_NAME].values())
    # Time-to-detect is recorded for detected scenarios.
    for row in rows:
        if row["detected"]:
            assert row["min_time_to_detect_s"] is not None
            assert row["min_time_to_detect_s"] >= 0.0
        else:
            assert row["median_time_to_detect_s"] is None


def test_run_evaluation_writes_artifacts_and_report(tmp_path: Path) -> None:
    out_dir = tmp_path / "results"
    report = tmp_path / "RESULTS.md"
    metrics = run_evaluation(
        out_dir=out_dir,
        report_path=report,
        seed=42,
        sessions_per_scenario=1,
        benign_seeds=(5,),
        benign_sessions_per_seed=12,
        ml_benign_sessions=12,
        ml_attack_sessions=22,
        make_plots=True,
    )

    for name in (
        "metrics.json",
        "per_scenario.csv",
        "ablation.csv",
        "benign_fp.csv",
        "ml_thresholds.csv",
        "ml_curves.csv",
        "overhead.csv",
    ):
        assert (out_dir / name).exists(), name
    for figure in metrics["figures"]:
        assert (out_dir / metrics["figures"][figure]).exists(), figure
    assert report.exists()
    saved = json.loads((out_dir / "metrics.json").read_text(encoding="utf-8"))
    assert saved["config"]["synthetic"] is True
    assert saved["config"]["active_ml_models"] == ["iforest-synth-v2", "seq-synth-v2"]
    assert saved["scenarios"] == sorted(ATTACK_SCENARIOS)
    assert len(saved["per_scenario"]) == len(LAYER_COMBOS) * len(ATTACK_SCENARIOS)

    ablation = {row["layers"]: row for row in saved["ablation"]}
    assert set(ablation) == {name for name, _ in LAYER_COMBOS}
    for row in ablation.values():
        assert row["benign_hours"] > 0
        # ML is advisory: benign-only streams never raise incidents.
        assert row["benign_incidents"] == 0
        assert row["benign_fp_incidents_per_hour"] == 0.0
    assert ablation[ALL_COMBO_NAME]["scenarios_detected"] == len(ATTACK_SCENARIOS)

    benign_rows = saved["benign"]
    assert len(benign_rows) == len(LAYER_COMBOS)
    assert all(row["incidents"] == 0 for row in benign_rows)

    ml = saved["ml"]
    assert set(ml["models"]) == {"ML-iforest", "ML-seq"}
    for data in ml["models"].values():
        assert 0.0 < data["roc_auc"] <= 1.0
        assert data["n_scored"] > 0
        assert len(data["thresholds"]) == len(saved["config"]["thresholds"])
        assert all(0.0 <= row["benign_alert_rate"] <= 1.0 for row in data["thresholds"])
    assert 0.0 < ml["combined"]["roc_auc"] <= 1.0
    assert ml["stream"]["events"] > 0

    overhead = saved["overhead"]
    assert len(overhead) == len(LAYER_COMBOS)
    assert all(row["ms_per_event"] > 0 and row["events"] > 0 for row in overhead)
    assert all("rss_before_mb" in row and "rss_delta_mb" in row for row in overhead)

    with (out_dir / "ablation.csv").open(newline="", encoding="utf-8") as handle:
        csv_rows = list(csv.DictReader(handle))
    assert len(csv_rows) == len(LAYER_COMBOS)
    with (out_dir / "per_scenario.csv").open(newline="", encoding="utf-8") as handle:
        assert len(list(csv.DictReader(handle))) == len(LAYER_COMBOS) * len(ATTACK_SCENARIOS)

    text = report.read_text(encoding="utf-8")
    for marker in (
        "**All data is SYNTHETIC.**",
        "## Summary",
        "## Per-scenario detection",
        "## Ablation",
        "## Benign-only streams",
        "## ML layer: precision / recall by threshold",
        "## Backend overhead",
        "A05_mass_file_change",
        "figures/per_scenario.png",
    ):
        assert marker in text, marker
