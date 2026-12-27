"""Detection layer contracts: Signal schema and the Detector interface.

Every layer (IOC, rules, chains, ML) returns Signal objects so correlation and the
dashboard never need to know which layer produced a finding.
"""

from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from agent.schema import Event
from backend.enrichment.processes import EnrichedEvent

_NAMESPACE = uuid.UUID("6f6d706c-6564-7265-6400-000000000001")


class Signal(BaseModel):
    """One detection finding (SPEC.md section 5)."""

    model_config = ConfigDict(extra="forbid")

    signal_id: str
    layer: str = Field(pattern=r"^(ioc|rule|chain|ml)$")
    rule_id: str | None = None
    host: str
    ts: str
    process_key: str
    score: float = Field(ge=0.0, le=1.0)
    technique_id: str | None = None
    reason: str
    evidence_event_ids: list[str]

    @field_validator("signal_id")
    @classmethod
    def _uuid(cls, value: str) -> str:
        uuid.UUID(value)
        return value


def make_signal(
    *,
    layer: str,
    rule_id: str,
    host: str,
    ts: str,
    process_key: str,
    score: float,
    technique_id: str | None,
    reason: str,
    evidence_event_ids: list[str],
) -> Signal:
    """Build a Signal with a deterministic id so replay never duplicates it."""
    key = "|".join(
        [layer, rule_id, host, ts, process_key, ",".join(evidence_event_ids)]
    )
    signal_id = str(uuid.uuid5(_NAMESPACE, key))
    return Signal(
        signal_id=signal_id,
        layer=layer,
        rule_id=rule_id,
        host=host,
        ts=ts,
        process_key=process_key,
        score=score,
        technique_id=technique_id,
        reason=reason,
        evidence_event_ids=evidence_event_ids,
    )


def signal_process_key(enriched: EnrichedEvent) -> str:
    """Process identity for a signal: resolved process row, else the event's own key."""
    if enriched.process is not None:
        return str(enriched.process["process_key"])
    event: Event = enriched.event
    if event.process is not None:
        from agent.schema import make_process_key

        return make_process_key(event.host, event.process.pid, event.process.start_time)
    if event.net is not None:
        from agent.schema import make_process_key

        return make_process_key(event.host, event.net.pid, event.net.process_start_time)
    if event.file is not None:
        return f"{event.host}:pid:{event.file.pid}"
    return f"{event.host}:unresolved:{event.event_id}"


class Detector(ABC):
    """A detection layer inspects one enriched event and returns Signals."""

    layer: str

    @abstractmethod
    def evaluate(self, enriched: EnrichedEvent) -> list[Signal]:
        """Return zero or more signals for this event."""

    def to_dict(self) -> dict[str, Any]:
        return {"layer": self.layer, "class": type(self).__name__}
