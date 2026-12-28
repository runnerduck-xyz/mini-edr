"""Heartbeat client + API: stores last_seen, spool size and sensor stats per host."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from agent.heartbeat import HeartbeatSender, sensor_stats_for, spool_size_bytes
from backend.api.main import app

KEY = "test-key"
HEADERS = {"X-API-Key": KEY}
client = TestClient(app)


def test_heartbeat_api_stores_and_updates_last_seen_per_host(db_path: Path) -> None:
    first = client.post(
        "/heartbeat",
        json={
            "host": "host-a",
            "event_rate": 12.5,
            "spool_size": 2048,
            "sensor_stats": {"AuditdProcessSensor": {"events": 10}},
            "agent_ts": "2026-12-27T10:00:00.000Z",
        },
        headers=HEADERS,
    )
    assert first.status_code == 200
    body = first.json()
    assert body["ok"] is True and body["host"] == "host-a"
    assert body["event_rate"] == 12.5 and body["spool_size"] == 2048

    client.post(
        "/heartbeat",
        json={"host": "host-a", "event_rate": 3.0, "spool_size": 0, "sensor_stats": {}},
        headers=HEADERS,
    )
    client.post("/heartbeat", json={"host": "host-b"}, headers=HEADERS)

    listed = client.get("/heartbeats", headers=HEADERS).json()
    assert listed["count"] == 2
    by_host = {row["host"]: row for row in listed["heartbeats"]}
    assert by_host["host-a"]["event_rate"] == 3.0
    assert isinstance(by_host["host-a"]["sensor_stats"], dict)
    assert by_host["host-a"]["last_seen"].endswith("Z")

    one = client.get("/heartbeats", params={"host": "host-b"}, headers=HEADERS).json()
    assert one["count"] == 1 and one["heartbeats"][0]["host"] == "host-b"

    assert client.post("/heartbeat", json={"host": ""}, headers=HEADERS).status_code == 422
    assert client.get("/heartbeats").status_code == 401
    assert client.post("/heartbeat", json={"host": "h"}).status_code == 401


def test_heartbeat_history_is_appended_while_latest_row_stays_one_per_host(
    db_path: Path,
) -> None:
    from backend.api.heartbeat import list_heartbeat_history
    from backend.storage import db

    for rate in (1.0, 2.0, 3.0):
        response = client.post(
            "/heartbeat",
            json={"host": "hist-host", "event_rate": rate, "spool_size": 0, "sensor_stats": {}},
            headers=HEADERS,
        )
        assert response.status_code == 200
    client.post("/heartbeat", json={"host": "other-host"}, headers=HEADERS)

    latest = client.get("/heartbeats", params={"host": "hist-host"}, headers=HEADERS).json()
    assert latest["count"] == 1
    assert latest["heartbeats"][0]["event_rate"] == 3.0

    history = list_heartbeat_history(host="hist-host")
    assert len(history) == 3
    assert history == sorted(history)

    with db.connect_db(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM heartbeats").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM heartbeat_history").fetchone()[0] == 4

    assert len(list_heartbeat_history(host="hist-host", since=history[1])) == 2
    assert list_heartbeat_history(host="hist-host", until=history[0]) == [history[0]]
    assert list_heartbeat_history(host="missing-host") == []


def test_heartbeat_sender_payload_and_key() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"ok": True, "host": "host-a"})

    with HeartbeatSender(
        "http://backend", "host-a", api_key=KEY, transport=httpx.MockTransport(handler)
    ) as sender:
        result = sender.send(
            event_rate=5.0,
            spool_size=100,
            sensor_stats={"NetSensor": {"seen": 2}},
            agent_ts="2026-12-27T10:00:00.000Z",
        )

    assert result["ok"] is True
    request = requests[0]
    assert request.url.path == "/heartbeat"
    assert request.headers["X-API-Key"] == KEY
    payload = json.loads(request.content)
    assert payload == {
        "host": "host-a",
        "event_rate": 5.0,
        "spool_size": 100,
        "sensor_stats": {"NetSensor": {"seen": 2}},
        "agent_ts": "2026-12-27T10:00:00.000Z",
    }


def test_heartbeat_sender_requires_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("EDR_API_KEY", raising=False)
    with pytest.raises(ValueError, match="EDR_API_KEY"):
        HeartbeatSender("http://backend", "host-a")


def test_heartbeat_sender_raises_on_http_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    with HeartbeatSender(
        "http://backend", "host-a", api_key=KEY, transport=httpx.MockTransport(handler)
    ) as sender:
        with pytest.raises(httpx.HTTPStatusError):
            sender.send()


def test_spool_size_bytes_counts_jsonl_only(tmp_path: Path) -> None:
    spool = tmp_path / "spool"
    assert spool_size_bytes(spool) == 0
    spool.mkdir()
    (spool / "a.jsonl").write_bytes(b"x" * 10)
    (spool / "b.jsonl").write_bytes(b"y" * 5)
    (spool / "ignore.txt").write_bytes(b"z" * 100)
    assert spool_size_bytes(spool) == 15


def test_sensor_stats_for_safe_and_keyed_by_class_name() -> None:
    class Good:
        def stats(self) -> dict[str, int]:
            return {"events": 4}

    class Bad:
        def stats(self) -> dict[str, int]:
            raise RuntimeError("broken")

    class NoStats:
        pass

    stats = sensor_stats_for([Good(), Bad(), NoStats()])
    assert stats == {
        "Good": {"events": 4},
        "Bad": {"error": "broken"},
    }


def test_heartbeat_loop_cli_once_posts_to_api(db_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The agent heartbeat entry point can send one heartbeat to the FastAPI app."""
    from agent import heartbeat as heartbeat_module

    monkeypatch.setenv("EDR_API_KEY", KEY)
    monkeypatch.setenv("EDR_DB_PATH", str(db_path))
    calls: list[dict[str, Any]] = []

    class FakeSender:
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            pass

        def send(self, **kwargs: Any) -> dict[str, Any]:
            calls.append(kwargs)
            response = client.post(
                "/heartbeat",
                json={"host": "host-cli", **kwargs},
                headers=HEADERS,
            )
            response.raise_for_status()
            return response.json()

        def close(self) -> None:
            pass

    monkeypatch.setattr(heartbeat_module, "HeartbeatSender", FakeSender)
    code = heartbeat_module.main(["--host", "host-cli", "--once", "--spool-dir", str(db_path.parent)])
    assert code == 0
    assert len(calls) == 1 and calls[0]["spool_size"] == 0
