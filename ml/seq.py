"""Model B: DeepLog-style LSTM next-token predictor over per-tree token sequences."""

from __future__ import annotations

import math
from collections import Counter
from typing import Any, Sequence

import torch
import torch.nn as nn

PAD_TOKEN = "<pad>"
UNK_TOKEN = "<unk>"
DEFAULT_WINDOW = 32
DEFAULT_SPAN = 4


def resolve_device(name: str | torch.device = "auto") -> torch.device:
    """Resolve auto|cpu|cuda to a torch device; explicit cuda fails clearly if absent."""
    if isinstance(name, torch.device):
        return name
    choice = str(name).strip().lower()
    if choice == "auto":
        # Use CUDA when available, else CPU (same rule for training and inference).
        return torch.device("cuda" if torch.cuda.is_available() else "cpu")
    if choice == "cpu":
        return torch.device("cpu")
    if choice == "cuda":
        if not torch.cuda.is_available():
            raise RuntimeError(
                "CUDA requested but torch.cuda.is_available() is False; "
                "install a CUDA build of torch or use --device cpu/auto"
            )
        return torch.device("cuda")
    raise ValueError(f"unknown device {name!r}; choose auto, cpu or cuda")


def get_device() -> torch.device:
    return resolve_device("auto")


class SeqLSTM(nn.Module):
    """Embedding -> LSTM -> linear logits predicting the next token at each position."""

    def __init__(
        self,
        vocab_size: int,
        embed_dim: int = 16,
        hidden_dim: int = 32,
        num_layers: int = 1,
    ) -> None:
        super().__init__()
        self.vocab_size = vocab_size
        self.embed_dim = embed_dim
        self.hidden_dim = hidden_dim
        self.num_layers = num_layers
        self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=0)
        self.lstm = nn.LSTM(
            embed_dim, hidden_dim, num_layers=num_layers, batch_first=True
        )
        self.head = nn.Linear(hidden_dim, vocab_size)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        embedded = self.embedding(x)
        out, _ = self.lstm(embedded)
        return self.head(out)


def build_vocab(sequences: Sequence[Sequence[str]]) -> list[str]:
    """Vocabulary with fixed indices: 0=<pad>, 1=<unk>, then tokens by frequency/name."""
    counts: Counter[str] = Counter()
    for sequence in sequences:
        counts.update(sequence)
    tokens = sorted(
        (token for token in counts if token not in (PAD_TOKEN, UNK_TOKEN)),
        key=lambda token: (-counts[token], token),
    )
    return [PAD_TOKEN, UNK_TOKEN, *tokens]


def encode_tokens(tokens: Sequence[str], vocab: list[str]) -> list[int]:
    index = {token: i for i, token in enumerate(vocab)}
    return [index.get(token, 1) for token in tokens]


def build_windows(
    sequences: Sequence[Sequence[str]], window: int = DEFAULT_WINDOW, stride: int = 8
) -> list[list[str]]:
    """Slice each sequence into chunks of at most window+1 tokens for next-token training."""
    windows: list[list[str]] = []
    for sequence in sequences:
        tokens = list(sequence)
        if len(tokens) < 2:
            continue
        if len(tokens) <= window + 1:
            windows.append(tokens)
            continue
        for start in range(0, len(tokens) - 1, max(1, stride)):
            chunk = tokens[start : start + window + 1]
            if len(chunk) >= 2:
                windows.append(chunk)
        tail = tokens[-(window + 1) :]
        if tail not in windows:
            windows.append(tail)
    return windows


def train_sequence_model(
    token_sequences: Sequence[Sequence[str]],
    *,
    seed: int = 42,
    epochs: int = 6,
    embed_dim: int = 16,
    hidden_dim: int = 32,
    num_layers: int = 1,
    lr: float = 1e-2,
    batch_size: int = 16,
    window: int = DEFAULT_WINDOW,
    device: str | torch.device | None = None,
) -> tuple[SeqLSTM, list[str], dict[str, Any]]:
    """Train the LSTM next-token model on benign token sequences."""
    torch.manual_seed(seed)
    vocab = build_vocab(token_sequences)
    windows = build_windows(token_sequences, window=window)
    if not windows:
        raise ValueError("need at least one token sequence with >= 2 events")

    examples: list[tuple[list[int], list[int]]] = []
    for chunk in windows:
        ids = encode_tokens(chunk, vocab)
        examples.append((ids[:-1], ids[1:]))

    resolved_device = resolve_device(device if device is not None else "auto")
    model = SeqLSTM(len(vocab), embed_dim, hidden_dim, num_layers).to(resolved_device)
    optimizer = torch.optim.Adam(model.parameters(), lr=lr)
    loss_fn = nn.CrossEntropyLoss(ignore_index=0)
    generator = torch.Generator().manual_seed(seed)

    for _epoch in range(max(1, epochs)):
        order = torch.randperm(len(examples), generator=generator).tolist()
        model.train()
        for start in range(0, len(order), batch_size):
            batch = [examples[i] for i in order[start : start + batch_size]]
            max_len = max(len(x) for x, _ in batch)
            x_t = torch.zeros((len(batch), max_len), dtype=torch.long, device=resolved_device)
            y_t = torch.zeros((len(batch), max_len), dtype=torch.long, device=resolved_device)
            for row, (x_ids, y_ids) in enumerate(batch):
                x_t[row, : len(x_ids)] = torch.tensor(x_ids, dtype=torch.long, device=resolved_device)
                y_t[row, : len(y_ids)] = torch.tensor(y_ids, dtype=torch.long, device=resolved_device)
            optimizer.zero_grad()
            logits = model(x_t)
            loss = loss_fn(logits.reshape(-1, logits.size(-1)), y_t.reshape(-1))
            loss.backward()
            optimizer.step()

    model.eval()
    params = {
        "vocab_size": len(vocab),
        "embed_dim": embed_dim,
        "hidden_dim": hidden_dim,
        "num_layers": num_layers,
        "epochs": epochs,
        "lr": lr,
        "batch_size": batch_size,
        "window": window,
        "seed": seed,
        "n_windows": len(examples),
    }
    return model, vocab, params


def sequence_surprisals(
    model: SeqLSTM,
    vocab: list[str],
    tokens: Sequence[str],
    *,
    device: torch.device | None = None,
) -> list[float]:
    """Surprisal (-log p) of each token after the first, given its prefix."""
    if len(tokens) < 2:
        return []
    use_device = device or next(model.parameters()).device
    ids = encode_tokens(tokens, vocab)
    x = torch.tensor([ids[:-1]], dtype=torch.long, device=use_device)
    with torch.no_grad():
        logits = model(x)[0]
        log_probs = torch.log_softmax(logits, dim=-1)
        targets = torch.tensor(ids[1:], dtype=torch.long, device=use_device)
        picked = log_probs.gather(1, targets.unsqueeze(1)).squeeze(1)
        return [float(-value) for value in picked.cpu().tolist()]


def raw_score_tokens(
    model: SeqLSTM,
    vocab: list[str],
    tokens: Sequence[str],
    *,
    window: int = DEFAULT_WINDOW,
    span: int = DEFAULT_SPAN,
    device: torch.device | None = None,
) -> float | None:
    """Anomaly = mean surprisal of the last `span` events in the window."""
    if len(tokens) < 2:
        return None
    recent = list(tokens[-(window + 1) :])
    surprisals = sequence_surprisals(model, vocab, recent, device=device)
    if not surprisals:
        return None
    tail = surprisals[-max(1, min(span, len(surprisals))) :]
    return float(sum(tail) / len(tail))


def iter_sequence_raw_scores(
    model: SeqLSTM,
    vocab: list[str],
    sequences: Sequence[Sequence[str]],
    *,
    window: int = DEFAULT_WINDOW,
    span: int = DEFAULT_SPAN,
) -> list[float]:
    """Streaming-equivalent raw scores for every event position in each sequence."""
    scores: list[float] = []
    for tokens in sequences:
        tokens = list(tokens)
        for index in range(1, len(tokens)):
            slice_tokens = tokens[max(0, index - window) : index + 1]
            raw = raw_score_tokens(
                model, vocab, slice_tokens, window=window, span=span
            )
            if raw is not None:
                scores.append(raw)
    return scores
