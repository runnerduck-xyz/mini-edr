"""Model artifacts: save/load Isolation Forest and sequence bundles safely.

Security model:
- Isolation Forest uses sklearn + joblib, which is pickle-based and can execute code
  while loading. Only load models from the trusted `models_dir` (never world-writable
  or downloaded from an untrusted source).
- Sequence models are saved as a plain state_dict tensor archive (`model.pt`) plus a
  JSON config (`config.json`), and loaded with `torch.load(..., weights_only=True)`.
- Every artifact is verified against the sha256 recorded in the registry file (not
  only metadata.json), and group/world-writable model files are refused (POSIX
  permission bits; on Windows NTFS ACLs govern access and st_mode has no such bits).
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import torch

from ml.calibration import ECDFCalibrator
from ml.features import EXEC_FEATURE_NAMES, FeatureStats, extract_exec_features
from ml.seq import (
    DEFAULT_SPAN,
    DEFAULT_WINDOW,
    SeqLSTM,
    get_device,
    raw_score_tokens,
)


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass
class IForestModel:
    model_id: str
    model: Any
    stats: FeatureStats
    calibrator: ECDFCalibrator
    feature_names: list[str]

    def raw_score(self, enriched: Any) -> float:
        features = extract_exec_features(enriched, self.stats)
        arr = np.asarray([features], dtype=float)
        # sklearn score_samples is higher for normal; negate so bigger = more anomalous.
        return float(-self.model.score_samples(arr)[0])

    def raw_scores(self, enriched_events: Sequence[Any]) -> list[float]:
        """Vectorized raw scores for a batch (same math as raw_score, ~200x faster).

        sklearn's per-call validation dominates when scoring one row at a time, so
        batch inference builds the feature matrix once and calls score_samples once.
        """
        if not enriched_events:
            return []
        matrix = np.asarray(
            [extract_exec_features(item, self.stats) for item in enriched_events],
            dtype=float,
        )
        return [float(value) for value in -self.model.score_samples(matrix)]

    def calibrated_score(self, raw: float) -> float:
        return self.calibrator.transform(raw)

    def score(self, enriched: Any) -> float:
        return self.calibrated_score(self.raw_score(enriched))


@dataclass
class SequenceModelBundle:
    model_id: str
    model: SeqLSTM
    vocab: list[str]
    calibrator: ECDFCalibrator
    window: int = DEFAULT_WINDOW
    span: int = DEFAULT_SPAN
    device: torch.device | None = None

    def __post_init__(self) -> None:
        if self.device is None:
            self.device = get_device()
        self.model.to(self.device)
        self.model.eval()

    def raw_score_tokens(self, tokens: list[str]) -> float | None:
        return raw_score_tokens(
            self.model,
            self.vocab,
            tokens,
            window=self.window,
            span=self.span,
            device=self.device,
        )

    def calibrated_score(self, raw: float) -> float:
        return self.calibrator.transform(raw)

    def score_tokens(self, tokens: list[str]) -> float | None:
        raw = self.raw_score_tokens(tokens)
        if raw is None:
            return None
        return self.calibrated_score(raw)


def save_iforest_bundle(
    model_dir: str | Path,
    *,
    model_id: str,
    sklearn_model: Any,
    stats: FeatureStats,
    calibrator: ECDFCalibrator,
) -> tuple[Path, str]:
    directory = Path(model_dir)
    directory.mkdir(parents=True, exist_ok=True)
    artifact = directory / "model.joblib"
    bundle = {
        "kind": "iforest",
        "model": sklearn_model,
        "feature_stats": stats.to_dict(),
        "feature_names": list(EXEC_FEATURE_NAMES),
        "calibration": calibrator.to_dict(),
    }
    joblib.dump(bundle, artifact)
    os.chmod(artifact, 0o644)
    return artifact, sha256_file(artifact)


def save_sequence_bundle(
    model_dir: str | Path,
    *,
    model_id: str,
    model: SeqLSTM,
    vocab: list[str],
    calibrator: ECDFCalibrator,
    params: dict[str, Any],
) -> tuple[Path, str]:
    directory = Path(model_dir)
    directory.mkdir(parents=True, exist_ok=True)
    artifact = directory / "model.pt"
    config = {
        "kind": "seq",
        "model_config": {
            "vocab_size": len(vocab),
            "embed_dim": params.get("embed_dim", 16),
            "hidden_dim": params.get("hidden_dim", 32),
            "num_layers": params.get("num_layers", 1),
        },
        "vocab": list(vocab),
        "calibration": calibrator.to_dict(),
        "window": params.get("window", DEFAULT_WINDOW),
        "span": params.get("span", DEFAULT_SPAN),
    }
    config_path = directory / "config.json"
    config_path.write_text(
        json.dumps(config, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.chmod(config_path, 0o644)
    # Save only tensors in the torch archive; load with weights_only=True.
    state_dict = {k: v.detach().cpu() for k, v in model.state_dict().items()}
    torch.save(state_dict, artifact)
    os.chmod(artifact, 0o644)
    return artifact, sha256_file(artifact)


def write_metadata(model_dir: str | Path, metadata: dict[str, Any]) -> Path:
    directory = Path(model_dir)
    path = directory / "metadata.json"
    path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(path, 0o644)
    return path


def resolve_model_dir(model_spec: str | Path, models_dir: str | Path | None = None) -> Path:
    spec = Path(model_spec)
    if spec.is_dir():
        return spec
    if models_dir is not None:
        candidate = Path(models_dir) / spec
        if candidate.is_dir():
            return candidate
    raise FileNotFoundError(f"model not found: {model_spec!r} (models_dir={models_dir!r})")


def _check_model_file(path: Path) -> None:
    """Refuse symlinks and group/world-writable model files."""
    if path.is_symlink():
        raise ValueError(f"refusing to load symlinked model file: {path}")
    try:
        mode = path.stat().st_mode
    except OSError as exc:
        raise FileNotFoundError(f"model file missing: {path}") from exc
    if not stat.S_ISREG(mode):
        raise ValueError(f"model file is not a regular file: {path}")
    # WHY POSIX only: on Windows os.chmod only toggles read-only and st_mode reports
    # synthetic group/world write bits, so this check would reject every model file.
    if os.name == "posix" and mode & 0o022:
        raise ValueError(
            f"refusing to load group/world-writable model file {path} "
            f"(mode {stat.S_IMODE(mode):04o}; chmod 644 or stricter)"
        )


def _registry_sha256(
    model_id: str,
    metadata: dict[str, Any],
    registry_path: str | Path | None,
) -> tuple[str | None, Path | None]:
    path: Path | None
    if registry_path is not None:
        path = Path(registry_path)
    elif metadata.get("registry_path"):
        path = Path(str(metadata["registry_path"]))
    else:
        try:
            from agent.config import load_config

            path = Path(load_config()["registry_path"])
        except Exception:
            path = None
    if path is None:
        return None, None
    if not path.exists():
        raise ValueError(f"registry file not found for model {model_id!r}: {path}")
    registry = json.loads(path.read_text(encoding="utf-8"))
    entries = registry.get("models", []) if isinstance(registry, dict) else []
    for entry in entries:
        if isinstance(entry, dict) and str(entry.get("id")) == model_id:
            return str(entry.get("sha256") or ""), path
    raise ValueError(f"model {model_id!r} has no entry in registry {path}")


def load_model(
    model_spec: str | Path,
    models_dir: str | Path | None = None,
    *,
    verify_sha256: bool = True,
    registry_path: str | Path | None = None,
) -> tuple[IForestModel | SequenceModelBundle, dict[str, Any]]:
    """Load a saved model directory (or model id under models_dir) and metadata."""
    directory = resolve_model_dir(model_spec, models_dir)
    metadata_path = directory / "metadata.json"
    _check_model_file(metadata_path)
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    kind = metadata.get("kind", metadata.get("model_type"))
    artifact_name = metadata.get("artifact") or ("model.joblib" if kind == "iforest" else "model.pt")
    artifact = directory / artifact_name
    if not artifact.exists():
        raise FileNotFoundError(f"model artifact missing: {artifact}")
    _check_model_file(artifact)
    model_id = str(metadata.get("id", directory.name))
    if verify_sha256:
        actual_sha = sha256_file(artifact)
        saved_sha = metadata.get("sha256")
        if saved_sha and actual_sha != saved_sha:
            raise ValueError(
                f"sha256 mismatch for {artifact}: file {actual_sha[:12]}... "
                f"!= metadata {str(saved_sha)[:12]}..."
            )
        registry_sha, registry_file = _registry_sha256(model_id, metadata, registry_path)
        if registry_sha is None:
            raise ValueError(
                f"no registry entry for model {model_id!r}; cannot verify {artifact}"
            )
        if actual_sha != registry_sha:
            raise ValueError(
                f"sha256 mismatch for {artifact}: file {actual_sha[:12]}... "
                f"!= registry {registry_sha[:12]}... ({registry_file})"
            )

    if kind == "iforest":
        # joblib is pickle-based: the model directory must be a trusted location.
        bundle = joblib.load(artifact)
        model = IForestModel(
            model_id=model_id,
            model=bundle["model"],
            stats=FeatureStats.from_dict(bundle.get("feature_stats", {})),
            calibrator=ECDFCalibrator.from_dict(bundle.get("calibration", {})),
            feature_names=list(bundle.get("feature_names", EXEC_FEATURE_NAMES)),
        )
        return model, metadata

    if kind == "seq":
        config_path = directory / str(metadata.get("config", "config.json"))
        _check_model_file(config_path)
        payload = json.loads(config_path.read_text(encoding="utf-8"))
        state_dict = torch.load(artifact, map_location="cpu", weights_only=True)
        if not isinstance(state_dict, dict) or not all(
            isinstance(value, torch.Tensor) for value in state_dict.values()
        ):
            raise ValueError(f"invalid sequence model state_dict in {artifact}")
        config = payload["model_config"]
        seq_model = SeqLSTM(
            int(config["vocab_size"]),
            int(config.get("embed_dim", 16)),
            int(config.get("hidden_dim", 32)),
            int(config.get("num_layers", 1)),
        )
        seq_model.load_state_dict(state_dict)
        bundle = SequenceModelBundle(
            model_id=model_id,
            model=seq_model,
            vocab=list(payload["vocab"]),
            calibrator=ECDFCalibrator.from_dict(payload.get("calibration", {})),
            window=int(payload.get("window", DEFAULT_WINDOW)),
            span=int(payload.get("span", DEFAULT_SPAN)),
        )
        return bundle, metadata

    raise ValueError(f"unsupported model kind: {kind!r}")
