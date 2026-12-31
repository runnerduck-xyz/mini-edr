"""Load config.yaml. One place, so no component invents its own default path."""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = REPO_ROOT / "config.yaml"

# Keys every component may rely on (SPEC.md section 2: nothing is hard-coded).
REQUIRED_KEYS = (
    "host",
    "backend_url",
    "poll_interval",
    "dry_run",
    "batch_size",
    "flush_interval",
    "db_path",
    "spool_dir",
)

# These hold filesystem paths; relative values are anchored to the config file's folder
# so running from another working directory never writes to the wrong place.
PATH_KEYS = (
    "db_path",
    "spool_dir",
    "audit_log_path",
    "rules_dir",
    "iocs_dir",
    "chains_dir",
    "datasets_dir",
    "registry_path",
    "benign_log_path",
    "attack_log_path",
    "models_dir",
    "quarantine_dir",
    "state_dir",
    "allowlist_file",
)

# Optional keys with defaults (M3 keys stay optional so older configs still load).
DEFAULT_FILE_WATCH = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/cron.d",
    "/etc/crontab",
    "/etc/cron.daily",
    "/var/spool/cron",
    "/etc/systemd/system",
    "/root/.ssh",
    "/home/*/.ssh",
    "/tmp/edr_sandbox",
]

DEFAULT_TREE_STOP_SET = [
    "systemd",
    "init",
    "sshd",
    "login",
    "gdm*",
    "lightdm",
    "sddm",
    "tmux",
    "screen",
]

DEFAULTS: dict[str, Any] = {
    "process_source": "psutil",
    "audit_log_path": "/var/log/audit/audit.log",
    "file_watch": list(DEFAULT_FILE_WATCH),
    "rules_dir": "rules/rules",
    "iocs_dir": "rules/ioc",
    "chains_dir": "rules/chains",
    "tree_stop_set": list(DEFAULT_TREE_STOP_SET),
    "datasets_dir": "data/datasets",
    "registry_path": "data/registry.json",
    "benign_log_path": "data/benign_runs.jsonl",
    # S12: attack simulation runs log (start/end/run_id per run).
    "attack_log_path": "data/attack_runs.jsonl",
    "benign_web_target": "http://localhost/",
    "models_dir": "models",
    # S9: ML layer. `ml_models` lists the model ids (or absolute paths) under
    # models_dir to run, each as its own detector; an empty list disables ML.
    # `ml_model` is the legacy single-model key and is still honored.
    "ml_model": "",
    "ml_models": [],
    "ml_signal_min_score": 0.995,
    "ml_can_raise_incident_alone": False,
    # S10: policy, responder and heartbeat.
    "response_mode": "approval",
    "allowlist_file": "rules/allowlist.yml",
    "quarantine_dir": "data/quarantine",
    "state_dir": "data/responder",
    "isolation_minutes": 10.0,
    "tmp_dirs": ["/tmp", "/var/tmp", "/dev/shm"],
    "heartbeat_interval": 30.0,
}
PROCESS_SOURCES = ("psutil", "auditd")

PLACEHOLDER_HOST = "REPLACE_WITH_HOSTNAME"


def resolve_ml_models(config: dict[str, Any]) -> list[str]:
    """Model ids for the ML layer: legacy `ml_model` first, then `ml_models`, deduped.

    Both keys are optional so older configs (only `ml_model`) and the multi-model
    config (`ml_models: [iforest-..., seq-...]`) keep working.
    """
    specs: list[str] = []
    legacy = str(config.get("ml_model") or "").strip()
    if legacy:
        specs.append(legacy)
    raw = config.get("ml_models") or []
    if isinstance(raw, (list, tuple)):
        specs.extend(str(item).strip() for item in raw if str(item).strip())
    unique: list[str] = []
    for spec in specs:
        if spec not in unique:
            unique.append(spec)
    return unique


def load_config(path: Path | str | None = None) -> dict[str, Any]:
    """Read the YAML config, resolve `host: auto` and relative paths, validate keys."""
    config_path = Path(path) if path is not None else DEFAULT_CONFIG_PATH

    with config_path.open(encoding="utf-8") as handle:
        config = yaml.safe_load(handle) or {}

    missing = [key for key in REQUIRED_KEYS if key not in config]
    if missing:
        raise ValueError(f"{config_path} is missing required keys: {', '.join(missing)}")

    host = str(config["host"]).strip()
    if host == PLACEHOLDER_HOST:
        raise ValueError(
            f"{config_path}: host is still the placeholder '{PLACEHOLDER_HOST}'; "
            "set it to a host name or 'auto'"
        )
    if host == "auto":
        # WHY: the same config ships to the dev laptop and the victim VM; the hostname differs.
        host = socket.gethostname()
    if not host:
        raise ValueError(f"{config_path}: host must not be empty")
    config["host"] = host

    # Old configs used ml_threshold; treat it as an alias for the new key.
    if "ml_signal_min_score" not in config and "ml_threshold" in config:
        config["ml_signal_min_score"] = config.pop("ml_threshold")

    for key, default in DEFAULTS.items():
        config.setdefault(key, default)

    ml_model = config.get("ml_model")
    if ml_model is None:
        ml_model = ""
    if not isinstance(ml_model, str):
        raise ValueError(f"{config_path}: ml_model must be a model id string")
    config["ml_model"] = ml_model.strip()

    ml_models = config.get("ml_models")
    if ml_models is None:
        ml_models = []
    if not isinstance(ml_models, list) or not all(
        isinstance(item, str) and item.strip() for item in ml_models
    ):
        raise ValueError(
            f"{config_path}: ml_models must be a list of non-empty model ids"
        )
    config["ml_models"] = [item.strip() for item in ml_models]

    ml_score = float(config["ml_signal_min_score"])
    if not 0.0 <= ml_score <= 1.0:
        raise ValueError(f"{config_path}: ml_signal_min_score must be in [0, 1]")
    config["ml_signal_min_score"] = ml_score
    ml_alone = config["ml_can_raise_incident_alone"]
    if not isinstance(ml_alone, bool):
        raise ValueError(f"{config_path}: ml_can_raise_incident_alone must be true/false")
    config["ml_can_raise_incident_alone"] = ml_alone

    process_source = str(config["process_source"])
    if process_source not in PROCESS_SOURCES:
        raise ValueError(
            f"{config_path}: process_source must be one of {', '.join(PROCESS_SOURCES)}, "
            f"got {process_source!r}"
        )
    config["process_source"] = process_source

    for key in PATH_KEYS:
        candidate = Path(str(config[key])).expanduser()
        if not candidate.is_absolute():
            candidate = config_path.resolve().parent / candidate
        config[key] = str(candidate)

    mode = str(config["response_mode"])
    if mode not in ("auto", "approval"):
        raise ValueError(
            f"{config_path}: response_mode must be 'auto' or 'approval', got {mode!r}"
        )
    config["response_mode"] = mode
    isolation_minutes = float(config["isolation_minutes"])
    if isolation_minutes <= 0:
        raise ValueError(f"{config_path}: isolation_minutes must be > 0")
    config["isolation_minutes"] = isolation_minutes
    heartbeat_interval = float(config["heartbeat_interval"])
    if heartbeat_interval <= 0:
        raise ValueError(f"{config_path}: heartbeat_interval must be > 0")
    config["heartbeat_interval"] = heartbeat_interval
    tmp_dirs = config.get("tmp_dirs")
    if not isinstance(tmp_dirs, list) or not all(isinstance(item, str) for item in tmp_dirs):
        raise ValueError(f"{config_path}: tmp_dirs must be a list of directory paths")

    return config
