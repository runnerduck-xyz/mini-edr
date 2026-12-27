"""Detection pipeline: ingest background tasks, persistence, replay idempotency, API."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from agent.schema import new_event
from backend.api.main import app
from backend.detection.ioc import IOCDetector
from backend.detection.pipeline import run_detection
from backend.detection.replay import replay
from backend.detection.rules import RuleDetector
from backend.detection.store import query_signals
from backend.storage import db

HEADERS = {"X-API-Key": "test-key"}
client = TestClient(app)


def nginx_shell_event(ts: str = "2026-12-14T15:00:00.000Z"):
    return new_event(
        "host-a",
        "process_exec",
        ts=ts,
        source="auditd",
        process={
            "pid": 500,
            "ppid": 200,
            "start_time": 1000.0,
            "exe": "/bin/bash",
            "cmdline": "bash -c id",
            "user": "www-data",
            "parent_exe": "/usr/sbin/nginx",
        },
    )


def test_run_detection_persists_signals_idempotently(tmp_path: Path) -> None:
    db_file = tmp_path / "events.db"
    db.init_db(db_file)
    event = nginx_shell_event()
    db.insert_events([event], db_file)
    detector = RuleDetector.from_dir(Path(__file__).parent.parent / "rules" / "rules")

    result = run_detection([event], db_path=db_file, detectors=[detector])

    assert result == {"events": 1, "signals": 1, "incidents": 1}
    stored = query_signals(db_path=db_file)
    assert len(stored) == 1
    assert stored[0]["rule_id"] == "R001"
    assert stored[0]["layer"] == "rule"
    assert stored[0]["evidence_event_ids"] == [event.event_id]

    # Replaying the same event must not duplicate the signal.
    again = run_detection([event], db_path=db_file, detectors=[detector])
    assert again["signals"] == 0
    assert again["incidents"] == 0
    assert len(query_signals(db_path=db_file)) == 1


def test_run_detection_combines_ioc_and_rules(tmp_path: Path) -> None:
    db_file = tmp_path / "events.db"
    db.init_db(db_file)
    ioc_dir = tmp_path / "ioc"
    ioc_dir.mkdir()
    (ioc_dir / "ips.txt").write_text("203.0.113.66\n", encoding="utf-8")
    events = [
        nginx_shell_event(),
        new_event(
            "host-a",
            "net_connect",
            ts="2026-12-14T15:00:01.000Z",
            source="psutil",
            net={
                "pid": 500,
                "process_start_time": 1000.0,
                "src_ip": "10.0.0.2",
                "src_port": 51000,
                "dst_ip": "203.0.113.66",
                "dst_port": 443,
                "proto": "tcp",
                "direction": "outbound",
            },
        ),
    ]
    db.insert_events(events, db_file)
    detector = RuleDetector.from_dir(Path(__file__).parent.parent / "rules" / "rules")

    result = run_detection(
        events, db_path=db_file, detectors=[IOCDetector(ioc_dir), detector]
    )

    assert result["signals"] == 2
    layers = {row["layer"] for row in query_signals(db_path=db_file)}
    assert layers == {"ioc", "rule"}


def test_ingest_runs_detection_in_background_and_replay_is_idempotent(db_path: Path) -> None:
    payload = nginx_shell_event().model_dump(mode="json")

    response = client.post("/ingest", json=[payload], headers=HEADERS)
    assert response.status_code == 200
    assert response.json()["accepted"] == 1

    signals = client.get("/signals", headers=HEADERS).json()
    assert signals["count"] == 1
    assert signals["signals"][0]["rule_id"] == "R001"

    # Retrying the same event creates no duplicate signal.
    client.post("/ingest", json=[payload], headers=HEADERS)
    assert client.get("/signals", headers=HEADERS).json()["count"] == 1

    replayed = replay(since="2026-12-14T00:00:00.000Z", db_path=db_path)
    assert replayed["events"] == 1
    assert replayed["signals"] == 0


def test_replay_creates_signals_for_stored_events(db_path: Path) -> None:
    event = nginx_shell_event()
    db.insert_events([event], db_path)

    result = replay(host="host-a", db_path=db_path)

    assert result == {"events": 1, "signals": 1, "incidents": 1}
    assert query_signals(db_path=db_path)[0]["rule_id"] == "R001"
    assert replay(host="host-a", db_path=db_path)["signals"] == 0


def test_signals_endpoint_requires_key_and_filters(db_path: Path) -> None:
    event = nginx_shell_event()
    db.insert_events([event], db_path)
    run_detection([event], db_path=db_path, detectors=[RuleDetector.from_dir(Path(__file__).parent.parent / "rules" / "rules")])

    assert client.get("/signals").status_code == 401
    filtered = client.get("/signals", params={"layer": "rule", "rule_id": "R001"}, headers=HEADERS)
    assert filtered.status_code == 200
    assert filtered.json()["count"] == 1
    assert client.get("/signals", params={"layer": "ioc"}, headers=HEADERS).json()["count"] == 0
    assert client.get("/signals", params={"since": "bad"}, headers=HEADERS).status_code == 422
