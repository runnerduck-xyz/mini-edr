"""Benchmark sequence-model training and scoring on CPU vs CUDA.

`scripts/benchmark_seq.py` is the runnable demo; the pure function here is reused
by tests. GPU memory is the peak allocated bytes reported by PyTorch.
"""

from __future__ import annotations

import time
from typing import Any, Sequence

import torch

from ml.seq import (
    DEFAULT_SPAN,
    DEFAULT_WINDOW,
    iter_sequence_raw_scores,
    resolve_device,
    train_sequence_model,
)


def benchmark_sequence_device(
    token_sequences: Sequence[Sequence[str]],
    *,
    device: str = "cpu",
    seed: int = 42,
    epochs: int = 2,
    window: int = DEFAULT_WINDOW,
    span: int = DEFAULT_SPAN,
) -> dict[str, Any]:
    """Train and score the sequence model on one device and report timings/memory."""
    resolved = resolve_device(device)
    if resolved.type == "cuda":
        torch.cuda.synchronize(resolved)
        torch.cuda.reset_peak_memory_stats(resolved)

    start = time.perf_counter()
    model, vocab, params = train_sequence_model(
        token_sequences,
        seed=seed,
        epochs=epochs,
        window=window,
        device=resolved,
    )
    scores = iter_sequence_raw_scores(
        model, vocab, token_sequences, window=window, span=span
    )
    if resolved.type == "cuda":
        torch.cuda.synchronize(resolved)
    wall = time.perf_counter() - start

    peak_bytes = None
    if resolved.type == "cuda":
        peak_bytes = int(torch.cuda.max_memory_allocated(resolved))

    return {
        "device": str(resolved),
        "device_name": (
            torch.cuda.get_device_name(resolved) if resolved.type == "cuda" else "cpu"
        ),
        "train_and_score_wall_seconds": round(wall, 4),
        "n_windows": int(params["n_windows"]),
        "n_scores": len(scores),
        "max_memory_allocated_bytes": peak_bytes,
    }
