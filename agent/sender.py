"""Ship events to the backend in batches, with retries and an on-disk spool.

Why batch: one HTTP request per event would mean tens of requests per second per host
and a database write per event. A small batch is one request and one transaction.
Why spool: a backend restart or network blip must not lose telemetry. Failed batches
are parked as JSONL files and resent before anything newer, oldest file first.
"""

from __future__ import annotations

import logging
import os
import time
import uuid
from collections.abc import Sequence
from pathlib import Path

import httpx

from agent.schema import Event

logger = logging.getLogger(__name__)

MAX_TRIES = 3
# Outcomes of one send attempt sequence.
SENT = "sent"
REJECTED = "rejected"  # 4xx: permanent, retrying would only repeat the error
FAILED = "failed"  # network error or 5xx after all retries


class Sender:
    """Collects events and POSTs them to {backend_url}/ingest in batches."""

    def __init__(
        self,
        backend_url: str,
        api_key: str | None = None,
        batch_size: int = 50,
        flush_interval: float = 2.0,
        spool_dir: Path | str = "data/agent_spool",
        *,
        transport: httpx.BaseTransport | None = None,
        retry_backoff: float = 0.5,
        timeout: float = 5.0,
    ) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")
        if not backend_url:
            raise ValueError("backend_url must not be empty")

        key = api_key if api_key is not None else os.environ.get("EDR_API_KEY")
        if not key:
            raise ValueError("EDR_API_KEY is not set and no api_key was given")

        self.backend_url = backend_url.rstrip("/")
        self.api_key = key
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        self.spool_dir = Path(spool_dir)
        self.retry_backoff = retry_backoff

        # transport is injected by tests (httpx.MockTransport); None means real network.
        self._client = httpx.Client(
            base_url=self.backend_url, timeout=timeout, transport=transport
        )
        self._batch: list[Event] = []
        self._last_flush = time.monotonic()

        # Counters for the CLI summary and the notebook; never reset.
        self.events_sent = 0
        self.events_spooled = 0
        self.events_rejected = 0

    # ---- filling the batch -------------------------------------------------------

    def add(self, event: Event) -> None:
        self._batch.append(event)
        if len(self._batch) >= self.batch_size:
            self.flush()

    def add_events(self, events: Sequence[Event]) -> None:
        for event in events:
            self.add(event)

    def tick(self) -> None:
        """Call regularly: flushes on time even when no new events arrive."""
        if self._batch and time.monotonic() - self._last_flush >= self.flush_interval:
            self.flush()

    def pending(self) -> int:
        return len(self._batch)

    # ---- lifecycle ----------------------------------------------------------------

    def close(self) -> None:
        """Flush what is left and close the HTTP client."""
        try:
            self.flush()
        finally:
            self._client.close()

    def __enter__(self) -> Sender:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # ---- sending --------------------------------------------------------------------

    def flush(self) -> None:
        """Resend spooled files first, then send the current batch (if any)."""
        self._resend_spool()

        if not self._batch:
            self._last_flush = time.monotonic()
            return

        batch = self._batch
        self._batch = []
        self._last_flush = time.monotonic()

        outcome = self._post(batch)
        if outcome == SENT:
            self.events_sent += len(batch)
        elif outcome == REJECTED:
            self.events_rejected += len(batch)  # logged in _post; dropping avoids a loop
        else:
            self._spool(batch)

    def _post(self, events: Sequence[Event]) -> str:
        """POST one batch, retrying network errors and 5xx with exponential backoff."""
        payload = [event.model_dump(mode="json") for event in events]
        headers = {"X-API-Key": self.api_key}

        for attempt in range(1, MAX_TRIES + 1):
            try:
                response = self._client.post("/ingest", json=payload, headers=headers)
            except httpx.HTTPError as exc:  # connection refused, timeout, DNS, ...
                logger.warning("ingest attempt %d/%d failed: %s", attempt, MAX_TRIES, exc)
            else:
                if response.status_code < 300:
                    self._log_rejected(response)
                    return SENT
                if 400 <= response.status_code < 500:
                    # Retrying a bad request or bad key will never succeed.
                    logger.error(
                        "backend rejected batch with HTTP %s: %s",
                        response.status_code,
                        response.text[:300],
                    )
                    return REJECTED
                logger.warning(
                    "ingest attempt %d/%d got HTTP %s",
                    attempt,
                    MAX_TRIES,
                    response.status_code,
                )

            if attempt < MAX_TRIES:
                time.sleep(self.retry_backoff * (2 ** (attempt - 1)))

        return FAILED

    @staticmethod
    def _log_rejected(response: httpx.Response) -> None:
        """Per-event rejections inside an accepted batch are logged, not retried."""
        try:
            rejected = response.json().get("rejected", [])
        except ValueError:
            return
        for item in rejected:
            logger.error("event at index %s rejected: %s", item.get("index"), item.get("error"))

    # ---- spool ----------------------------------------------------------------------

    def _spool(self, batch: Sequence[Event]) -> None:
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        # Nanosecond timestamp prefix keeps lexical order == chronological order, which
        # is what "oldest first" needs on resend.
        final = self.spool_dir / f"{time.time_ns()}-{uuid.uuid4().hex[:8]}.jsonl"
        temp = final.with_suffix(".tmp")
        lines = "".join(event.model_dump_json() + "\n" for event in batch)
        temp.write_text(lines, encoding="utf-8")
        temp.replace(final)  # atomic: a crash never leaves a half-written .jsonl behind

        self.events_spooled += len(batch)
        logger.error("backend unreachable: spooled %d events to %s", len(batch), final)

    def _resend_spool(self) -> None:
        if not self.spool_dir.is_dir():
            return

        for path in sorted(self.spool_dir.glob("*.jsonl")):
            events = self._read_spool_file(path)
            if events is None:
                continue

            outcome = self._post(events)
            if outcome == SENT:
                # Delete only after the backend confirmed the batch.
                path.unlink(missing_ok=True)
                self.events_sent += len(events)
                logger.info("resent spooled batch %s (%d events)", path.name, len(events))
            elif outcome == REJECTED:
                # Permanent refusal: keep the data for inspection but stop retrying it.
                rejected_path = path.with_suffix(".rejected")
                path.replace(rejected_path)
                self.events_rejected += len(events)
                logger.error(
                    "spooled batch %s rejected; moved to %s", path.name, rejected_path.name
                )
            else:
                # Backend is still down: stop here so we do not hammer it file by file.
                logger.warning("backend still unreachable; %s stays spooled", path.name)
                return

    def _read_spool_file(self, path: Path) -> list[Event] | None:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
            return [Event.model_validate_json(line) for line in lines if line.strip()]
        except (OSError, ValueError) as exc:
            logger.error("cannot read spool file %s: %s", path.name, exc)
            path.replace(path.with_suffix(".bad"))
            return None
