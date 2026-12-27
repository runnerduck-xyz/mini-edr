"""Model artifacts: save/load Isolation Forest and sequence bundles with sha256 checks."""

from __future__ import annotations

import hashlib
import json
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
    payload = {
        "kind": "seq",
        "state_dict": {k: v.cpu() for k, v in model.state_dict().items()},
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
    torch.save(payload, artifact)
    return artifact, sha256_file(artifact)


def write_metadata(model_dir: str | Path, metadata: dict[str, Any]) -> Path:
    directory = Path(model_dir)
    path = directory / "metadata.json"
    path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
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


def load_model(
    model_spec: str | Path,
    models_dir: str | Path | None = None,
    *,
    verify_sha256: bool = True,
) -> tuple[IForestModel | SequenceModelBundle, dict[str, Any]]:
    """Load a saved model directory (or model id under models_dir) and metadata."""
    directory = resolve_model_dir(model_spec, models_dir)
    metadata = json.loads((directory / "metadata.json").read_text(encoding="utf-8"))
    kind = metadata.get("kind", metadata.get("model_type"))
    artifact_name = metadata.get("artifact") or ("model.joblib" if kind == "iforest" else "model.pt")
    artifact = directory / artifact_name
    if not artifact.exists():
        raise FileNotFoundError(f"model artifact missing: {artifact}")
    saved_sha = metadata.get("sha256")
    if verify_sha256 and saved_sha and sha256_file(artifact) != saved_sha:
        raise ValueError(f"sha256 mismatch for {artifact}")

    model_id = str(metadata.get("id", directory.name))
    if kind == "iforest":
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
        payload = torch.load(artifact, map_location="cpu", weights_only=False)
        config = payload["model_config"]
        seq_model = SeqLSTM(
            int(config["vocab_size"]),
            int(config.get("embed_dim", 16)),
            int(config.get("hidden_dim", 32)),
            int(config.get("num_layers", 1)),
        )
        seq_model.load_state_dict(payload["state_dict"])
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
