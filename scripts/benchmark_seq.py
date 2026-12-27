#!/usr/bin/env python3
"""Benchmark sequence-model training+scoring on CPU vs CUDA.

Run from the repo root:
    python scripts/benchmark_seq.py
    python scripts/benchmark_seq.py --epochs 2 --sessions 8 --devices cpu,cuda

Uses the synthetic stream (seed fixed) to build per-tree token sequences, then
trains the LSTM on each requested device and prints wall time and PyTorch's
peak allocated GPU memory. Missing CUDA is reported as skipped, not an error.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.simulator import events_only, generate_labeled_events  # noqa: E402
from ml.benchmark import benchmark_sequence_device  # noqa: E402
from ml.features import (  # noqa: E402
    enrich_events_in_memory,
    token_sequences_by_tree,
)


def synthetic_sequences(*, seed: int, sessions: int) -> list[list[str]]:
    """Build benign per-tree token sequences from the synthetic simulator."""
    items = generate_labeled_events(
        seed=seed, n_benign_sessions=sessions, n_attack_sessions=0
    )
    enriched = enrich_events_in_memory(events_only(items))
    grouped = token_sequences_by_tree(enriched, stop_set=("systemd", "sshd"))
    sequences = []
    for key in sorted(grouped):
        tokens = [token for _, token in grouped[key]]
        if len(tokens) >= 2:
            sequences.append(tokens)
    if not sequences:
        raise RuntimeError("synthetic stream produced no usable token sequences")
    return sequences


def format_row(result: dict) -> str:
    peak = result["max_memory_allocated_bytes"]
    memory = f"{peak / (1024 * 1024):.2f} MiB" if peak is not None else "n/a"
    return (
        f"| {result['device']} | {result['device_name']} | "
        f"{result['train_and_score_wall_seconds']:.4f} | {memory} | "
        f"{result['n_windows']} | {result['n_scores']} |"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark LSTM training CPU vs CUDA")
    parser.add_argument("--epochs", type=int, default=2)
    parser.add_argument("--sessions", type=int, default=8)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--devices", default="cpu,cuda")
    args = parser.parse_args(argv)

    sequences = synthetic_sequences(seed=args.seed, sessions=args.sessions)
    print(f"sequences={len(sequences)} tokens={sum(len(s) for s in sequences)}")
    print("| device | name | wall_s | peak GPU mem | windows | scores |")
    print("|---|---|---|---|---|---|")
    for name in [item.strip() for item in args.devices.split(",") if item.strip()]:
        if name == "cuda" and not __import__("torch").cuda.is_available():
            print("| cuda | unavailable (skipped) | - | - | - | - |")
            continue
        try:
            result = benchmark_sequence_device(
                sequences, device=name, seed=args.seed, epochs=args.epochs
            )
        except RuntimeError as exc:
            print(f"| {name} | error: {exc} | - | - | - | - |")
            continue
        print(format_row(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
