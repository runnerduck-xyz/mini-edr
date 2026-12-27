"""Sender: batching, retries, spooling, resend order, 4xx handling, end-to-end."""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from agent.schema import Event, new_event
from agent.sender import Sender
from backend.api.main import app
from backend.storage import db

API_KEY = "test-key"


def make_event(pid: int) -> Event:
    return new_event(
        "host-a",
        "process_exec",
        process={"pid": pid, "ppid": 1, "start_time": 1.0, "exe": "/bin/true"},
    )


class Backend:
    """Fake backend for httpx.MockTransport: records requests, fails on demand."""

    def __init__(self, statuses: list[int] | None = None, connect_errors: int = 0) -> None:
        self.statuses = list(statuses or [])
        self.connect_errors = connect_errors
        self.up = True
        self.requests: list[httpx.Request] = []

    def payloads(self) -> list[list[dict]]:
        return [json.loads(request.content) for request in self.requests]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if not self.up:
            raise httpx.ConnectError("connection refused", request=request)
        if self.connect_errors > 0:
            self.connect_errors -= 1
            raise httpx.ConnectError("connection reset", request=request)
        status = self.statuses.pop(0) if self.statuses else 200
        if status == 200:
            count = len(json.loads(request.content))
            return httpx.Response(200, json={"accepted": count, "duplicates": 0, "rejected": []})
        return httpx.Response(status, json={"detail": "boom"})


def make_sender(backend: Backend, tmp_path: Path, **overrides: object) -> Sender:
    kwargs: dict[str, object] = {
        "backend_url": "http://backend.test",
        "api_key": API_KEY,
        "batch_size": 2,
        "flush_interval": 60.0,
        "spool_dir": tmp_path / "spool",
        "transport": httpx.MockTransport(backend),
        "retry_backoff": 0.001,
    }
    kwargs.update(overrides)
    return Sender(**kwargs)


def spool_files(tmp_path: Path) -> list[Path]:
    folder = tmp_path / "spool"
    return sorted(folder.glob("*.jsonl")) if folder.is_dir() else []


def test_batches_by_size_and_sends_api_key(tmp_path: Path) -> None:
    backend = Backend()
    sender = make_sender(backend, tmp_path, batch_size=2)

    sender.add(make_event(1))
    assert backend.requests == [] and sender.pending() == 1

    sender.add(make_event(2))
    assert len(backend.requests) == 1
    assert sender.pending() == 0
    assert [item["process"]["pid"] for item in backend.payloads()[0]] == [1, 2]
    assert backend.requests[0].headers["X-API-Key"] == API_KEY
    assert backend.requests[0].url == "http://backend.test/ingest"
    assert sender.events_sent == 2

    sender.close()  # nothing left: no extra request
    assert len(backend.requests) == 1


def test_flushes_after_interval_even_without_new_events(tmp_path: Path) -> None:
    backend = Backend()
    sender = make_sender(backend, tmp_path, batch_size=50, flush_interval=0.05)

    sender.add(make_event(1))
    sender.tick()
    assert backend.requests == []

    time.sleep(0.06)
    sender.tick()

    assert len(backend.requests) == 1
    assert sender.events_sent == 1
    sender.close()


def test_retries_then_succeeds_on_5xx(tmp_path: Path) -> None:
    backend = Backend(statuses=[500, 503, 200])
    sender = make_sender(backend, tmp_path, batch_size=1)

    sender.add(make_event(1))
    sender.close()

    assert len(backend.requests) == 3  # initial try + 2 retries, no more
    assert sender.events_sent == 1
    assert spool_files(tmp_path) == []


def test_retries_on_network_error_then_succeeds(tmp_path: Path) -> None:
    backend = Backend(connect_errors=2)
    sender = make_sender(backend, tmp_path, batch_size=1)

    sender.add(make_event(1))

    assert len(backend.requests) == 3
    assert sender.events_sent == 1
    assert sender.events_spooled == 0


def test_spools_batch_when_backend_is_down(tmp_path: Path) -> None:
    backend = Backend()
    backend.up = False
    sender = make_sender(backend, tmp_path, batch_size=2)

    sender.add_events([make_event(1), make_event(2)])

    assert len(backend.requests) == 3  # max 3 tries, then give up
    files = spool_files(tmp_path)
    assert len(files) == 1
    lines = files[0].read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["process"]["pid"] for line in lines] == [1, 2]
    assert sender.events_spooled == 2
    assert sender.events_sent == 0
    assert sender.pending() == 0  # batch was moved to disk, not kept in memory
    sender.close()
    assert len(spool_files(tmp_path)) == 1  # close() with an empty batch keeps the spool


def test_resends_oldest_spooled_file_first_and_deletes_it(tmp_path: Path) -> None:
    backend = Backend()
    backend.up = False
    sender = make_sender(backend, tmp_path, batch_size=1)
    sender.add(make_event(1))
    sender.add(make_event(2))
    assert len(spool_files(tmp_path)) == 2

    backend.up = True
    backend.requests.clear()
    recovery = make_sender(backend, tmp_path, batch_size=5, flush_interval=60.0)
    recovery.flush()  # empty batch: only the spool is resent

    assert [[item["process"]["pid"] for item in batch] for batch in backend.payloads()] == [
        [1],
        [2],
    ]
    assert spool_files(tmp_path) == []
    assert recovery.events_sent == 2


def test_spooled_file_kept_while_backend_still_down(tmp_path: Path) -> None:
    backend = Backend()
    backend.up = False
    sender = make_sender(backend, tmp_path, batch_size=1)
    sender.add(make_event(1))
    files = spool_files(tmp_path)
    assert len(files) == 1

    recovery = make_sender(backend, tmp_path, batch_size=5)
    recovery.flush()
    assert spool_files(tmp_path) == files  # still there

    backend.up = True
    recovery.flush()
    assert spool_files(tmp_path) == []
    assert recovery.events_sent == 1


def test_4xx_is_not_retried_and_not_spooled(tmp_path: Path) -> None:
    backend = Backend(statuses=[400])
    sender = make_sender(backend, tmp_path, batch_size=1)

    sender.add(make_event(1))
    sender.close()

    assert len(backend.requests) == 1  # no retry
    assert sender.events_rejected == 1
    assert sender.events_sent == 0
    assert spool_files(tmp_path) == []  # bad data is dropped, not parked forever


def test_rejected_spooled_file_is_moved_aside(tmp_path: Path) -> None:
    backend = Backend()
    backend.up = False
    make_sender(backend, tmp_path, batch_size=1).add(make_event(1))
    assert len(spool_files(tmp_path)) == 1

    backend.up = True
    backend.statuses = [400]
    backend.requests.clear()
    recovery = make_sender(backend, tmp_path, batch_size=5)
    recovery.flush()

    assert len(backend.requests) == 1
    assert spool_files(tmp_path) == []
    assert len(list((tmp_path / "spool").glob("*.rejected"))) == 1
    assert recovery.events_rejected == 1


def test_missing_api_key_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("EDR_API_KEY", raising=False)

    with pytest.raises(ValueError, match="EDR_API_KEY"):
        Sender("http://backend.test", spool_dir=tmp_path / "spool")


class AsgiBridgeTransport(httpx.BaseTransport):
    """Bridge Sender's sync httpx.Client to the FastAPI app through its ASGI TestClient."""

    def __init__(self, asgi_app) -> None:
        self._client = TestClient(asgi_app)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        response = self._client.request(
            request.method,
            request.url.path,
            headers=dict(request.headers),
            content=request.content,
        )
        return httpx.Response(response.status_code, content=response.content)


def test_sender_to_backend_to_db_end_to_end(db_path: Path, tmp_path: Path) -> None:
    events = [make_event(1), make_event(2), make_event(3)]

    def sender() -> Sender:
        return Sender(
            "http://testserver",
            api_key=API_KEY,
            batch_size=2,
            flush_interval=60.0,
            spool_dir=tmp_path / "spool",
            transport=AsgiBridgeTransport(app),
            retry_backoff=0.001,
        )

    first = sender()
    first.add_events(events)  # 2 events sent immediately, 3rd waits in the batch
    assert db.count_events(db_path) == 2
    first.close()  # flushes the 3rd event
    assert db.count_events(db_path) == 3
    assert first.events_sent == 3
    assert spool_files(tmp_path) == []

    # Sending the very same events again is idempotent: still 3 rows, no error.
    retry = sender()
    retry.add_events(events)
    retry.close()
    assert db.count_events(db_path) == 3
    assert retry.events_sent == 3

    listed = TestClient(app).get("/events", headers={"X-API-Key": API_KEY}).json()
    assert listed["count"] == 3
    assert {e["event_id"] for e in listed["events"]} == {e.event_id for e in events}
