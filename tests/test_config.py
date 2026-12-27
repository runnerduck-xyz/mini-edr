"""Config loader: host auto-resolution, placeholder rejection, relative path resolution."""

from __future__ import annotations

import socket
from pathlib import Path

import pytest
import yaml

from agent.config import load_config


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
    assert config["audit_log_path"].endswith("/var/log/audit/audit.log")


def test_unknown_process_source_is_rejected(tmp_path: Path) -> None:
    path = write_config(tmp_path / "config.yaml", process_source="ebpf")

    with pytest.raises(ValueError, match="process_source must be one of"):
        load_config(path)
