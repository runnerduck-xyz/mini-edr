"""L3 behavior chains: ordered predicates on events from the same process tree.

A chain completes when each step matches in order, all within `window_seconds`, in the
same tree (per host + tree root). The matcher is stateful; replay builds a fresh one
and feeds stored events chronologically, while live ingest reuses a per-database one.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re
from pathlib import Path
from typing import Any

import yaml

from backend.correlation.tree import DEFAULT_STOP_SET, tree_root_for_enriched
from backend.detection.base import Detector, Signal, make_signal, signal_process_key
from backend.detection.rules import (
    RuleError,
    event_fields,
    predicate_matches,
    validate_predicate_map,
)
from backend.enrichment.processes import EnrichedEvent

TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


@dataclass(frozen=True)
class Chain:
    id: str
    title: str
    technique: str
    score: float
    window_seconds: float
    steps: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "technique": self.technique,
            "score": self.score,
            "window_seconds": self.window_seconds,
            "steps": self.steps,
        }


def parse_chain(data: Any, source: str = "<chain>") -> Chain:
    errors: list[str] = []
    if not isinstance(data, dict):
        raise RuleError(f"{source}: chain must be a mapping")
    unknown = set(data) - {"id", "title", "technique", "score", "window_seconds", "steps"}
    if unknown:
        errors.append(f"{source}: unknown top-level keys: {sorted(unknown)}")
    for key in ("id", "title", "technique", "score", "window_seconds", "steps"):
        if key not in data:
            errors.append(f"{source}: missing required key {key!r}")

    chain_id = str(data.get("id", "")).strip()
    if not chain_id:
        errors.append(f"{source}: id must not be empty")
    title = str(data.get("title", "")).strip()
    if not title:
        errors.append(f"{source}: title must not be empty")
    technique = str(data.get("technique", "")).strip()
    if not TECHNIQUE_RE.match(technique):
        errors.append(f"{source}: technique {technique!r} must look like T1234 or T1234.567")

    raw_score = data.get("score")
    if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)) or not 0 <= float(raw_score) <= 1:
        errors.append(f"{source}: score must be a number between 0 and 1")
        score = 0.0
    else:
        score = float(raw_score)

    raw_window = data.get("window_seconds")
    if isinstance(raw_window, bool) or not isinstance(raw_window, (int, float)) or float(raw_window) <= 0:
        errors.append(f"{source}: window_seconds must be a positive number")
        window = 0.0
    else:
        window = float(raw_window)

    raw_steps = data.get("steps")
    steps: list[dict[str, Any]] = []
    if not isinstance(raw_steps, list) or not raw_steps:
        errors.append(f"{source}: steps must be a non-empty list")
    else:
        for index, raw_step in enumerate(raw_steps):
            where = f"{source}.steps[{index}]"
            if isinstance(raw_step, dict) and "match" in raw_step:
                # Optional {match: ..., not: ...} step form.
                unknown_step = set(raw_step) - {"match", "not"}
                if unknown_step:
                    errors.append(f"{where}: unknown keys {sorted(unknown_step)}")
                predicate = validate_predicate_map(raw_step.get("match"), f"{where}.match", errors)
                if "not" in raw_step:
                    not_pred = validate_predicate_map(raw_step.get("not"), f"{where}.not", errors)
                    if not_pred:
                        predicate = {**predicate, "__not__": not_pred}
            else:
                predicate = validate_predicate_map(raw_step, where, errors)
            steps.append(predicate)

    if errors:
        raise RuleError("; ".join(errors))
    return Chain(
        id=chain_id,
        title=title,
        technique=technique,
        score=score,
        window_seconds=window,
        steps=steps,
    )


class ChainMatcher:
    """Stateful matcher for parsed chains over one database / stream."""

    def __init__(
        self,
        chains: list[Chain],
        stop_set: tuple[str, ...] | list[str] = DEFAULT_STOP_SET,
    ) -> None:
        self.chains = list(chains)
        self.stop_set = tuple(stop_set)
        # (host, tree_root, chain_id) -> [(ts_epoch, event_id), ...]
        self._progress: dict[tuple[str, str, str], list[tuple[float, str]]] = {}

    def reset(self) -> None:
        self._progress.clear()

    @staticmethod
    def _step_matches(predicate: dict[str, Any], fields: dict[str, Any]) -> bool:
        not_pred = predicate.get("__not__")
        main = {k: v for k, v in predicate.items() if k != "__not__"}
        if not predicate_matches(main, fields):
            return False
        if not_pred and predicate_matches(not_pred, fields):
            return False
        return True

    def evaluate(self, enriched: EnrichedEvent) -> list[Signal]:
        event = enriched.event
        fields = event_fields(enriched)
        tree_root = tree_root_for_enriched(enriched, self.stop_set)
        process_key = signal_process_key(enriched)
        event_ts = _iso_to_epoch(event.ts)
        signals: list[Signal] = []

        for chain in self.chains:
            key = (event.host, tree_root, chain.id)
            progress = list(self._progress.get(key, []))

            # Drop stale prefix steps outside the sliding window.
            while progress and event_ts - progress[0][0] > chain.window_seconds:
                progress.pop(0)
            # An out-of-order older event cannot extend a newer partial chain.
            if progress and event_ts < progress[-1][0]:
                continue

            index = len(progress)
            if index < len(chain.steps) and self._step_matches(chain.steps[index], fields):
                progress.append((event_ts, event.event_id))
                if len(progress) == len(chain.steps):
                    signals.append(
                        make_signal(
                            layer="chain",
                            rule_id=chain.id,
                            host=event.host,
                            ts=event.ts,
                            process_key=process_key,
                            score=chain.score,
                            technique_id=chain.technique,
                            reason=f"{chain.id}: {chain.title}",
                            evidence_event_ids=[event_id for _, event_id in progress],
                        )
                    )
                    self._progress.pop(key, None)
                    continue
            if progress:
                self._progress[key] = progress
            else:
                self._progress.pop(key, None)
        return signals


class ChainDetector(Detector):
    """Detector wrapper around ChainMatcher (stateful)."""

    layer = "chain"

    def __init__(
        self,
        chains: list[Chain],
        stop_set: tuple[str, ...] | list[str] = DEFAULT_STOP_SET,
    ) -> None:
        self.matcher = ChainMatcher(chains, stop_set)
        self.chains = self.matcher.chains
        self.stop_set = self.matcher.stop_set

    @classmethod
    def from_dir(
        cls,
        chains_dir: str | Path,
        stop_set: tuple[str, ...] | list[str] = DEFAULT_STOP_SET,
    ) -> "ChainDetector":
        return cls(load_chains(chains_dir), stop_set)

    def evaluate(self, enriched: EnrichedEvent) -> list[Signal]:
        return self.matcher.evaluate(enriched)

    def reset(self) -> None:
        self.matcher.reset()


def _iso_to_epoch(ts: str) -> float:
    parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def load_chains(chains_dir: str | Path) -> list[Chain]:
    directory = Path(chains_dir)
    if not directory.exists():
        return []
    chains: list[Chain] = []
    seen: set[str] = set()
    errors: list[str] = []
    for path in sorted(directory.glob("*.yml")) + sorted(directory.glob("*.yaml")):
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            chain = parse_chain(raw, source=str(path))
        except (OSError, yaml.YAMLError, RuleError) as exc:
            errors.append(str(exc))
            continue
        if chain.id in seen:
            errors.append(f"{path}: duplicate chain id {chain.id!r}")
            continue
        seen.add(chain.id)
        chains.append(chain)
    if errors:
        raise RuleError("\n".join(errors))
    return chains
