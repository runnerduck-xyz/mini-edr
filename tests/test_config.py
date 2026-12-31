"""Config loader: host auto-resolution, placeholder rejection, relative path resolution."""

from __future__ import annotations

import socket
from pathlib import Path

import pytest
import yaml

from agent.config import load_config, resolve_ml_models


def write_config(path: Path, **overrides: object) -> Path:
    base: dict[str, object] = {
        "host": "auto",
        "backend_url": "http://127.0.0.1:8000",
        "poll_interval": 2.0,
        "dry_run": True,
        "batch_size": 50,
        "flush_interval": 2.0,
        "db_path": "data/edr.db",
        "spool_dir": "data/agent_spool",
    }
    base.update(overrides)
    path.write_text(yaml.safe_dump(base), encoding="utf-8")
    return path


def test_host_auto_resolves_to_gethostname(tmp_path: Path) -> None:
    config = load_config(write_config(tmp_path / "config.yaml", host="auto"))

    assert config["host"] == socket.gethostname()


def test_explicit_host_is_kept(tmp_path: Path) -> None:
    config = load_config(write_config(tmp_path / "config.yaml", host="victim-vm"))

    assert config["host"] == "victim-vm"


def test_placeholder_host_is_rejected_with_a_clear_error(tmp_path: Path) -> None:
    path = write_config(tmp_path / "config.yaml", host="REPLACE_WITH_HOSTNAME")

    with pytest.raises(ValueError, match="placeholder 'REPLACE_WITH_HOSTNAME'.*'auto'"):
        load_config(path)


def test_empty_host_is_rejected(tmp_path: Path) -> None:
    path = write_config(tmp_path / "config.yaml", host="  ")

    with pytest.raises(ValueError, match="must not be empty"):
        load_config(path)


def test_missing_key_names_the_key(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    data = yaml.safe_load(write_config(path).read_text())
    del data["spool_dir"]
    path.write_text(yaml.safe_dump(data))

    with pytest.raises(ValueError, match="missing required keys: spool_dir"):
        load_config(path)


def test_relative_paths_resolve_against_the_config_folder(tmp_path: Path) -> None:
    nested = tmp_path / "project"
    nested.mkdir()
    config = load_config(write_config(nested / "config.yaml"))

    assert config["db_path"] == str(nested.resolve() / "data/edr.db")
    assert config["spool_dir"] == str(nested.resolve() / "data/agent_spool")


def test_absolute_paths_are_left_alone(tmp_path: Path) -> None:
    absolute_db = tmp_path / "elsewhere" / "custom.db"
    config = load_config(write_config(tmp_path / "config.yaml", db_path=str(absolute_db)))

    assert config["db_path"] == str(absolute_db)


def test_repo_config_is_valid() -> None:
    config = load_config()

    assert config["host"] != "REPLACE_WITH_HOSTNAME"
    assert config["dry_run"] is True
    assert Path(config["db_path"]).is_absolute()


def test_m3_defaults_apply_when_keys_are_absent(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    data = yaml.safe_load(write_config(path).read_text())
    path.write_text(yaml.safe_dump(data))

    config = load_config(path)

    assert config["process_source"] == "psutil"
    assert Path(config["audit_log_path"]).is_absolute()
    # as_posix(): on Windows the anchored path uses backslashes.
    assert Path(config["audit_log_path"]).as_posix().endswith("/var/log/audit/audit.log")


def test_unknown_process_source_is_rejected(tmp_path: Path) -> None:
    path = write_config(tmp_path / "config.yaml", process_source="ebpf")

    with pytest.raises(ValueError, match="process_source must be one of"):
        load_config(path)


def test_ml_safety_defaults_and_legacy_threshold_alias(tmp_path: Path) -> None:
    config = load_config(write_config(tmp_path / "config.yaml"))
    assert config["ml_signal_min_score"] == 0.995
    assert config["ml_can_raise_incident_alone"] is False

    repo = load_config()
    assert repo["ml_signal_min_score"] == 0.995
    assert repo["ml_can_raise_incident_alone"] is False

    legacy = load_config(write_config(tmp_path / "legacy.yaml", ml_threshold=0.97))
    assert legacy["ml_signal_min_score"] == 0.97
    assert legacy["ml_can_raise_incident_alone"] is False


def test_ml_models_default_and_validation(tmp_path: Path) -> None:
    # Fresh configs without ML keys disable ML (empty list, empty legacy id).
    config = load_config(write_config(tmp_path / "config.yaml"))
    assert config["ml_model"] == ""
    assert config["ml_models"] == []
    assert resolve_ml_models(config) == []

    multi = load_config(
        write_config(
            tmp_path / "multi.yaml",
            ml_models=["iforest-synth-v2", "seq-synth-v2"],
        )
    )
    assert multi["ml_models"] == ["iforest-synth-v2", "seq-synth-v2"]
    assert resolve_ml_models(multi) == ["iforest-synth-v2", "seq-synth-v2"]

    for bad in ("seq-synth-v2", ["ok", ""], [42]):
        with pytest.raises(ValueError, match="ml_models must be a list"):
            load_config(write_config(tmp_path / "bad.yaml", ml_models=bad))
    with pytest.raises(ValueError, match="ml_model must be a model id string"):
        load_config(write_config(tmp_path / "bad2.yaml", ml_model=["x"]))


def test_resolve_ml_models_merges_legacy_and_list_without_duplicates() -> None:
    assert resolve_ml_models({"ml_model": "a"}).count("a") == 1
    assert resolve_ml_models({"ml_model": "a", "ml_models": ["a", "b", "a"]}) == ["a", "b"]
    assert resolve_ml_models({"ml_model": " ", "ml_models": ["b"]}) == ["b"]
    assert resolve_ml_models({}) == []


def test_s10_defaults_apply_and_paths_resolve(tmp_path: Path) -> None:
    config = load_config(write_config(tmp_path / "config.yaml"))

    assert config["response_mode"] == "approval"
    assert config["isolation_minutes"] == 10.0
    assert config["heartbeat_interval"] == 30.0
    assert config["tmp_dirs"] == ["/tmp", "/var/tmp", "/dev/shm"]
    assert Path(config["quarantine_dir"]) == tmp_path.resolve() / "data/quarantine"
    assert Path(config["allowlist_file"]) == tmp_path.resolve() / "rules/allowlist.yml"


@pytest.mark.parametrize(
    ("overrides", "match"),
    [
        ({"response_mode": "yolo"}, "response_mode must be"),
        ({"isolation_minutes": 0}, "isolation_minutes must be > 0"),
        ({"heartbeat_interval": -1}, "heartbeat_interval must be > 0"),
        ({"tmp_dirs": "/tmp"}, "tmp_dirs must be a list"),
    ],
)
def test_s10_config_validation(tmp_path: Path, overrides: dict[str, object], match: str) -> None:
    with pytest.raises(ValueError, match=match):
        load_config(write_config(tmp_path / "config.yaml", **overrides))
