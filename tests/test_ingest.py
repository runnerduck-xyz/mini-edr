"""HTTP API: auth, ingestion validation, duplicates, /events filters, /stats, startup rule."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agent.schema import new_event
from backend.api.main import app, create_app
from backend.storage import db

API_KEY = "test-key"
HEADERS = {"X-API-Key": API_KEY}

client = TestClient(app)


def make_payload(
    *,
    host: str = "host-a",
    ts: str = "2026-12-14T15:00:00.123Z",
    pid: int = 100,
    kind: str = "process",
) -> dict:
    if kind == "process":
        event = new_event(
            host,
            "process_exec",
            process={"pid": pid, "ppid": 1, "start_time": 1000.0, "exe": "/bin/true"},
        )
    else:
        event = new_event(
            host,
            "net_connect",
            net={
                "pid": pid,
                "process_start_time": 1000.0,
                "src_ip": "10.0.0.1",
                "src_port": 51234,
                "dst_ip": "93.184.216.34",
                "dst_port": 443,
                "proto": "tcp",
                "direction": "outbound",
            },
        )
    payload = event.model_dump(mode="json")
    payload["ts"] = ts
    return payload


def test_health_is_public(db_path: Path) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_valid_batch_is_stored(db_path: Path) -> None:
    batch = [make_payload(pid=1), make_payload(pid=2), make_payload(pid=3, kind="net")]

    response = client.post("/ingest", json=batch, headers=HEADERS)

    assert response.status_code == 200
    assert response.json() == {"accepted": 3, "duplicates": 0, "rejected": []}
    assert db.count_events(db_path) == 3

    listed = client.get("/events", headers=HEADERS).json()
    assert listed["count"] == 3
    assert {e["type"] for e in listed["events"]} == {"process_exec", "net_connect"}
    assert all(e["process_key"].startswith("host-a:") for e in listed["events"])


def test_partly_invalid_batch_keeps_the_valid_events(db_path: Path) -> None:
    batch = [
        make_payload(pid=1),
        {"schema_version": "1.0", "type": "process_exec"},  # missing event_id, host, ts
        make_payload(pid=2),
    ]

    response = client.post("/ingest", json=batch, headers=HEADERS)

    body = response.json()
    assert response.status_code == 200
    assert body["accepted"] == 2
    assert body["duplicates"] == 0
    assert len(body["rejected"]) == 1
    assert body["rejected"][0]["index"] == 1
    assert body["rejected"][0]["error"]
    assert db.count_events(db_path) == 2


def test_same_batch_twice_counts_duplicates_and_adds_no_rows(db_path: Path) -> None:
    batch = [make_payload(pid=1), make_payload(pid=2)]

    first = client.post("/ingest", json=batch, headers=HEADERS).json()
    second = client.post("/ingest", json=batch, headers=HEADERS).json()

    assert first == {"accepted": 2, "duplicates": 0, "rejected": []}
    assert second == {"accepted": 0, "duplicates": 2, "rejected": []}
    assert db.count_events(db_path) == 2


def test_duplicate_inside_one_batch(db_path: Path) -> None:
    event = make_payload(pid=1)

    body = client.post("/ingest", json=[event, event], headers=HEADERS).json()

    assert body == {"accepted": 1, "duplicates": 1, "rejected": []}
    assert db.count_events(db_path) == 1


@pytest.mark.parametrize(
    ("method", "path"),
    [("post", "/ingest"), ("get", "/events"), ("get", "/stats")],
)
def test_missing_api_key_is_401(db_path: Path, method: str, path: str) -> None:
    kwargs = {"json": [make_payload()]} if method == "post" else {}
    response = getattr(client, method)(path, **kwargs)

    assert response.status_code == 401


@pytest.mark.parametrize(
    ("method", "path"),
    [("post", "/ingest"), ("get", "/events"), ("get", "/stats")],
)
def test_wrong_api_key_is_401(db_path: Path, method: str, path: str) -> None:
    kwargs = {"json": [make_payload()]} if method == "post" else {}
    response = getattr(client, method)(path, headers={"X-API-Key": "wrong"}, **kwargs)

    assert response.status_code == 401
    assert db.count_events(db_path) == 0


def test_batch_over_limit_is_413(db_path: Path) -> None:
    response = client.post("/ingest", json=[{}] * 1001, headers=HEADERS)

    assert response.status_code == 413
    assert db.count_events(db_path) == 0


def test_batch_at_limit_is_allowed(db_path: Path) -> None:
    response = client.post("/ingest", json=[{}] * 1000, headers=HEADERS)

    assert response.status_code == 200
    body = response.json()
    assert body["accepted"] == 0
    assert len(body["rejected"]) == 1000


def test_events_filters(db_path: Path) -> None:
    batch = [
        make_payload(host="h1", pid=1, ts="2026-12-14T15:00:00.500Z"),
        make_payload(host="h1", pid=2, ts="2026-12-14T15:00:05.000Z"),
        make_payload(host="h2", pid=3, ts="2026-12-14T15:00:10.000Z", kind="net"),
    ]
    assert client.post("/ingest", json=batch, headers=HEADERS).json()["accepted"] == 3

    by_host = client.get("/events", params={"host": "h1"}, headers=HEADERS).json()
    by_type = client.get("/events", params={"type": "net_connect"}, headers=HEADERS).json()
    limited = client.get("/events", params={"limit": 1}, headers=HEADERS).json()
    # since without milliseconds must still include 15:00:00.500 (string comparison pitfall).
    since = client.get("/events", params={"since": "2026-12-14T15:00:00Z"}, headers=HEADERS).json()
    until = client.get("/events", params={"until": "2026-12-14T15:00:05Z"}, headers=HEADERS).json()

    assert [e["pid"] for e in by_host["events"]] == [1, 2]
    assert [e["pid"] for e in by_type["events"]] == [3]
    assert limited["count"] == 1 and limited["events"][0]["pid"] == 1
    assert [e["pid"] for e in since["events"]] == [1, 2, 3]
    assert [e["pid"] for e in until["events"]] == [1, 2]


def test_events_rejects_bad_query_params(db_path: Path) -> None:
    assert client.get("/events", params={"limit": 1001}, headers=HEADERS).status_code == 422
    assert client.get("/events", params={"limit": 0}, headers=HEADERS).status_code == 422
    assert client.get("/events", params={"type": "dns"}, headers=HEADERS).status_code == 422
    assert client.get("/events", params={"since": "yesterday"}, headers=HEADERS).status_code == 422


def test_stats_endpoint(db_path: Path) -> None:
    batch = [make_payload(host="h1", pid=1), make_payload(host="h2", pid=2, kind="net")]
    client.post("/ingest", json=batch, headers=HEADERS)

    response = client.get("/stats", headers=HEADERS)

    assert response.status_code == 200
    assert response.json() == {
        "total": 2,
        "by_type": {"process_exec": 1, "net_connect": 1},
        "by_host": {"h1": 1, "h2": 1},
        "first_ts": "2026-12-14T15:00:00.123Z",
        "last_ts": "2026-12-14T15:00:00.123Z",
    }


def test_backend_refuses_to_start_without_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("EDR_API_KEY", raising=False)

    with pytest.raises(RuntimeError, match="EDR_API_KEY is not set"):
        create_app()


def test_backend_still_accepts_schema_1_0_events(db_path: Path) -> None:
    payload = make_payload(pid=77)
    payload["schema_version"] = "1.0"
    payload.pop("source", None)

    response = client.post("/ingest", json=[payload], headers=HEADERS)

    assert response.status_code == 200
    assert response.json() == {"accepted": 1, "duplicates": 0, "rejected": []}
    stored = client.get("/events", headers=HEADERS).json()["events"][0]
    assert stored["event_id"] == payload["event_id"]


def test_ingest_rejects_any_string_field_over_16384(db_path: Path) -> None:
    oversized = make_payload(pid=1)
    oversized["process"]["cmdline"] = "x" * 16385
    oversized_host = make_payload(pid=2)
    oversized_host["host"] = "h" * 16385
    boundary = make_payload(pid=3)
    boundary["process"]["cmdline"] = "y" * 16384

    body = client.post(
        "/ingest", json=[oversized, oversized_host, boundary], headers=HEADERS
    ).json()

    assert body["accepted"] == 1
    assert len(body["rejected"]) == 2
    assert body["rejected"][0]["index"] == 0
    assert "string too long" in body["rejected"][0]["error"]
    assert body["rejected"][1]["index"] == 1
    assert "string too long" in body["rejected"][1]["error"]
    assert db.count_events(db_path) == 1
