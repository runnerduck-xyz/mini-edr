"""L4 ML Detector: loads the active model from config and scores enriched events.

Isolation Forest scores each process_exec independently. The sequence model keeps a
per-(host, tree root) sliding token window (up to 32 previous tokens) and scores the
most recent events' mean surprisal. Both scores are calibrated to [0,1] by the benign
validation ECDF; a signal is emitted only when the calibrated score >= threshold.
"""

from __future__ import annotations

from collections import deque
from pathlib import Path

from backend.correlation.tree import DEFAULT_STOP_SET, tree_root_for_enriched
from backend.detection.base import Detector, Signal, make_signal, signal_process_key
from backend.enrichment.processes import EnrichedEvent
from ml.features import token_for_enriched
from ml.models import IForestModel, load_model


class MLDetector(Detector):
    layer = "ml"

    def __init__(
        self,
        model_spec: str | Path,
        *,
        threshold: float = 0.995,
        models_dir: str | Path | None = None,
        stop_set: tuple[str, ...] | list[str] = DEFAULT_STOP_SET,
        verify_sha256: bool = True,
        registry_path: str | Path | None = None,
    ) -> None:
        self.bundle, self.metadata = load_model(
            model_spec,
            models_dir=models_dir,
            verify_sha256=verify_sha256,
            registry_path=registry_path,
        )
        self.model_id = self.bundle.model_id
        self.kind = "iforest" if isinstance(self.bundle, IForestModel) else "seq"
        self.threshold = float(threshold)
        self.stop_set = tuple(stop_set)
        self._histories: dict[tuple[str, str], deque[tuple[str, str]]] = {}

    def reset(self) -> None:
        self._histories.clear()

    def _signal(
        self,
        enriched: EnrichedEvent,
        score: float,
        reason: str,
        evidence_ids: list[str],
    ) -> Signal:
        event = enriched.event
        return make_signal(
            layer="ml",
            rule_id=f"ML-{self.kind}",
            host=event.host,
            ts=event.ts,
            process_key=signal_process_key(enriched),
            score=max(0.0, min(1.0, score)),
            technique_id=None,
            reason=reason,
            evidence_event_ids=evidence_ids,
        )

    def score_event(self, enriched: EnrichedEvent) -> float | None:
        """Calibrated score for one event (without thresholding)."""
        if isinstance(self.bundle, IForestModel):
            if enriched.event.type != "process_exec":
                return None
            return self.bundle.score(enriched)
        token = token_for_enriched(enriched)
        tree_root = tree_root_for_enriched(enriched, self.stop_set)
        key = (enriched.event.host, tree_root)
        history = self._histories.get(key)
        maxlen = self.bundle.window + 1
        if history is None:
            history = deque(maxlen=maxlen)
            self._histories[key] = history
        history.append((token, enriched.event.event_id))
        if len(history) < 2:
            return None
        tokens = [item[0] for item in history]
        return self.bundle.score_tokens(tokens)

    def evaluate(self, enriched: EnrichedEvent) -> list[Signal]:
        if isinstance(self.bundle, IForestModel):
            if enriched.event.type != "process_exec":
                return []
            raw = self.bundle.raw_score(enriched)
            score = self.bundle.calibrated_score(raw)
            if score < self.threshold:
                return []
            event = enriched.event
            exe = event.process.exe if event.process is not None else None
            reason = (
                f"ML IsolationForest model {self.model_id} scored {score:.2f} "
                f"for execution {exe or '<unknown>'}"
            )
            return [self._signal(enriched, score, reason, [event.event_id])]

        # Sequence model: append token and score the recent window.
        token = token_for_enriched(enriched)
        tree_root = tree_root_for_enriched(enriched, self.stop_set)
        key = (enriched.event.host, tree_root)
        history = self._histories.get(key)
        maxlen = self.bundle.window + 1
        if history is None:
            history = deque(maxlen=maxlen)
            self._histories[key] = history
        history.append((token, enriched.event.event_id))
        if len(history) < 2:
            return []
        raw = self.bundle.raw_score_tokens([item[0] for item in history])
        if raw is None:
            return []
        score = self.bundle.calibrated_score(raw)
        if score < self.threshold:
            return []
        span = max(1, min(self.bundle.span, len(history) - 1))
        evidence = [event_id for _, event_id in list(history)[-span:]]
        if enriched.event.event_id not in evidence:
            evidence.append(enriched.event.event_id)
        reason = (
            f"ML sequence model {self.model_id} scored {score:.2f} "
            f"(mean surprisal of last {span} event(s) in tree {tree_root})"
        )
        return [self._signal(enriched, score, reason, evidence)]

    def evaluate_batch(self, enriched_events: list[EnrichedEvent]) -> list[Signal]:
        """Score a batch of events; IForest is vectorized, the sequence model is per event.

        Same signals as calling evaluate() for every event in chronological order, but
        the Isolation Forest builds one feature matrix and calls score_samples once
        instead of paying sklearn's per-call overhead for each row.
        """
        ordered = sorted(enriched_events, key=lambda item: item.event.ts)
        if not isinstance(self.bundle, IForestModel):
            signals: list[Signal] = []
            for enriched in ordered:
                signals.extend(self.evaluate(enriched))
            return signals
        execs = [item for item in ordered if item.event.type == "process_exec"]
        if not execs:
            return []
        raws = self.bundle.raw_scores(execs)
        signals = []
        for enriched, raw in zip(execs, raws):
            score = self.bundle.calibrated_score(raw)
            if score < self.threshold:
                continue
            event = enriched.event
            exe = event.process.exe if event.process is not None else None
            reason = (
                f"ML IsolationForest model {self.model_id} scored {score:.2f} "
                f"for execution {exe or '<unknown>'}"
            )
            signals.append(self._signal(enriched, score, reason, [event.event_id]))
        return signals
