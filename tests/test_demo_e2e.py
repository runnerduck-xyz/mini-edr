"""W2 end-to-end demo tests: real uvicorn backend, real pipeline, dry-run responder."""

from __future__ import annotations

from pathlib import Path

from scripts.demo_e2e import build_parser, build_responder_config, run_demo


def test_demo_parser_defaults() -> None:
    args = build_parser().parse_args([])
    assert args.seed == 42
    assert args.benign_sessions == 20
    assert args.attack_sessions == 11
    assert args.keep is False
    assert args.serve == 0.0
    assert args.skip_dashboard_check is False


def test_responder_config_overrides_only_runtime_paths(tmp_path: Path) -> None:
    from agent.config import load_config

    base = load_config()
    config = build_responder_config(
        base, host="synthetic-host", base_url="http://127.0.0.1:9999", work_dir=tmp_path
    )
    assert config["host"] == "synthetic-host"
    assert config["backend_url"] == "http://127.0.0.1:9999"
    assert config["dry_run"] is True
    # Safety/allowlist settings are inherited unchanged.
    assert config["allowlist_file"] == base["allowlist_file"]
    assert config["response_mode"] == base["response_mode"]
    assert config["ml_models"] == base["ml_models"]


def test_demo_e2e_against_real_backend() -> None:
    printed: list[str] = []
    summary = run_demo(
        seed=42,
        benign_sessions=4,
        attack_sessions=11,
        keep=False,
        check_dashboard=True,
        serve_seconds=0.0,
        out=printed.append,
    )
    text = "\n".join(printed)

    # Synthetic stream ingested over HTTP and detected in the background.
    assert summary["synthetic"] is True
    assert summary["ml_models"] == ["iforest-synth-v2", "seq-synth-v2"]
    assert summary["events_ingested"] == summary["events_benign"] + summary["events_attack"]
    assert summary["events_attack"] > 0
    assert summary["signals_by_layer"].get("rule", 0) > 0
    assert summary["signals_by_layer"].get("chain", 0) > 0
    assert summary["signals_by_layer"].get("ml", 0) > 0
    assert summary["incidents_total"] >= 1

    # Pending actions were approved and the responder ran in DRY-RUN mode only.
    assert summary["pending_approved"] >= 1
    assert sum(summary["responder_results"].values()) == summary["pending_approved"]
    assert "completed" not in summary["responder_results"]  # never enforced
    assert summary["responder_results"].get("dry_run", 0) >= 1
    assert summary["would_have_contained"] >= 1
    assert summary["simulated_incidents"]
    for incident in summary["simulated_incidents"]:
        assert incident["would_have_contained"] == len(incident["simulated_actions"])
        for action in incident["simulated_actions"]:
            assert action["action"] and action["detail"]

    # Every dashboard page rendered against the live backend.
    assert summary["dashboard_pages_total"] == 6
    assert summary["dashboard_pages_ok"] == 6
    assert all(item["ok"] for item in summary["dashboard"])
    assert {item["page"] for item in summary["dashboard"]} == {
        "Overview",
        "Incidents",
        "Process explorer",
        "Detection coverage",
        "ML view",
        "System health",
    }

    # The demo is honest about what ran.
    assert "[1/8]" in text and "[8/8]" in text
    assert "DRY-RUN" in text
    assert "no process was killed, no file quarantined, no host isolated" in text
    assert "=== DEMO SUMMARY ===" in text
    assert "dashboard pages OK    : 6/6" in text
    # Temporary database folder is cleaned up when --keep/--serve are not used.
    assert not Path(summary["work_dir"]).exists()
