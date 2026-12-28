"""Correlation engine tests: grouping, noisy-OR, suppression, extension, states, API."""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agent.schema import new_event
from backend.api.main import app
from backend.correlation import engine
from backend.detection.base import Signal, make_signal
from backend.detection.store import insert_signals, query_signals
from backend.storage import db

HEADERS = {"X-API-Key": "test-key"}
client = TestClient(app)


def sig(
    layer: str = "rule",
    score: float = 0.9,
    ts: str = "2026-12-14T15:00:00.000Z",
    rule_id: str = "R001",
    host: str = "h1",
    process_key: str = "h1:100:1000.000",
    technique: str | None = "T1505.003",
) -> Signal:
    return make_signal(
        layer=layer,
        rule_id=rule_id,
        host=host,
        ts=ts,
        process_key=process_key,
        score=score,
        technique_id=technique,
        reason=f"{rule_id} fired",
        evidence_event_ids=[f"ev-{rule_id}-{ts}"],
    )


def test_noisy_or_math() -> None:
    # Two rule signals 0.5 * 0.9 = 0.45 each.
    assert engine.noisy_or([sig(score=0.5), sig(score=0.5)]) == pytest.approx(1 - 0.55**2)
    # IOC 1.0 saturates to 1.0.
    assert engine.noisy_or([sig(layer="ioc", score=1.0), sig(score=0.5)]) == pytest.approx(1.0)
    assert engine.noisy_or([]) == 0.0


def test_qualification_threshold_and_lone_ml_suppression() -> None:
    # Single strong rule: 0.85*0.9=0.765 >= 0.7.
    assert engine.incident_qualifies([sig(score=0.85)])
    # Single weak rule: risk 0.45, one layer.
    assert not engine.incident_qualifies([sig(score=0.5)])
    # Two layers even below 0.7 risk.
    assert engine.incident_qualifies([sig(score=0.3, layer="rule"), sig(score=0.3, layer="ml")])
    # Lone ML never raises by default, even at perfect confidence.
    assert not engine.incident_qualifies([sig(layer="ml", score=0.8), sig(layer="ml", score=0.8), sig(layer="ml", score=0.8)])
    assert not engine.incident_qualifies([sig(layer="ml", score=0.95)])
    assert not engine.incident_qualifies([sig(layer="ml", score=1.0)])
    # Explicit opt-in restores the >= 0.9 lone-ML exception.
    assert engine.incident_qualifies(
        [sig(layer="ml", score=0.95)], ml_can_raise_incident_alone=True
    )
    assert not engine.incident_qualifies(
        [sig(layer="ml", score=0.8)], ml_can_raise_incident_alone=True
    )
    # ML still adds risk alongside another layer (two layers raise regardless).
    assert engine.incident_qualifies([sig(layer="ml", score=0.95), sig(layer="rule", score=0.8)])


def test_lone_ml_does_not_create_incident(tmp_path: Path) -> None:
    db_file = tmp_path / "db.sqlite"
    db.init_db(db_file)
    signal = sig(layer="ml", score=0.999)
    db_signals = insert_signals([signal], tree_roots={signal.signal_id: "h1:100:1000.000"}, db_path=db_file)
    assert engine.correlate_signals(db_signals, {signal.signal_id: "h1:100:1000.000"}, db_path=db_file) == []
    assert engine.list_incidents(db_path=db_file) == []
    stored = query_signals(db_path=db_file)
    assert stored[0]["incident_id"] is None

    # Opt-in config allows a high-confidence lone ML incident.
    incident_ids = engine.correlate_signals(
        db_signals,
        {signal.signal_id: "h1:100:1000.000"},
        db_path=db_file,
        ml_can_raise_incident_alone=True,
    )
    assert len(incident_ids) == 1


def test_weak_pending_signals_merge_when_threshold_reached(tmp_path: Path) -> None:
    db_file = tmp_path / "db.sqlite"
    db.init_db(db_file)
    first = sig(score=0.5, ts="2026-12-14T15:00:00.000Z", rule_id="R015")
    second = sig(score=0.9, ts="2026-12-14T15:00:30.000Z", rule_id="R002")
    roots = {first.signal_id: "root", second.signal_id: "root"}
    insert_signals([first, second], tree_roots=roots, db_path=db_file)

    incident_ids = engine.correlate_signals([first, second], roots, db_path=db_file)
    assert len(incident_ids) == 1
    incident = engine.get_incident(incident_ids[0], db_path=db_file)
    assert {s["signal_id"] for s in incident["signals"]} == {first.signal_id, second.signal_id}
    assert incident["risk_score"] == pytest.approx(1 - (1 - 0.45) * (1 - 0.81))
    assert {s["incident_id"] for s in query_signals(db_path=db_file)} == {incident_ids[0]}


def test_incident_detail_signal_evidence_uuid_list(db_path: Path) -> None:
    """Regression: pending stored signals must keep evidence UUIDs as a list."""
    ev1, ev2 = str(uuid.uuid4()), str(uuid.uuid4())
    first = make_signal(
        layer="rule",
        rule_id="R001",
        host="h1",
        ts="2026-12-14T15:00:00.000Z",
        process_key="h1:100:1000.000",
        score=0.5,
        technique_id="T1505.003",
        reason="first rule fired",
        evidence_event_ids=[ev1],
    )
    second = make_signal(
        layer="rule",
        rule_id="R002",
        host="h1",
        ts="2026-12-14T15:00:30.000Z",
        process_key="h1:100:1000.000",
        score=0.95,
        technique_id="T1059.004",
        reason="second rule fired",
        evidence_event_ids=[ev2],
    )
    roots = {first.signal_id: "root", second.signal_id: "root"}
    insert_signals([first, second], tree_roots=roots, db_path=db_path)
    incident_ids = engine.correlate_signals([first, second], roots, db_path=db_path)
    assert len(incident_ids) == 1

    detail = client.get(f"/incidents/{incident_ids[0]}", headers=HEADERS).json()
    evidence = {
        s["signal_id"]: s["evidence_event_ids"] for s in detail["signals"]
    }
    assert evidence[first.signal_id] == [ev1]
    assert evidence[second.signal_id] == [ev2]
    for ids in evidence.values():
        for event_id in ids:
            assert str(uuid.UUID(event_id)) == event_id


def test_grouping_by_host_tree_and_window(tmp_path: Path) -> None:
    db_file = tmp_path / "db.sqlite"
    db.init_db(db_file)
    s1 = sig(score=0.9, ts="2026-12-14T15:00:00.000Z", rule_id="R001")
    s2 = sig(score=0.9, ts="2026-12-14T15:01:00.000Z", rule_id="R002")
    roots = {s1.signal_id: "root-a", s2.signal_id: "root-a"}
    insert_signals([s1, s2], tree_roots=roots, db_path=db_file)
    ids = engine.correlate_signals([s1, s2], roots, db_path=db_file)
    assert len(ids) == 1  # same tree, within 5 min -> one incident, extended not duplicated
    incident = engine.get_incident(ids[0], db_path=db_file)
    assert len(incident["signals"]) == 2
    assert incident["first_ts"] == s1.ts and incident["last_ts"] == s2.ts
    assert len(engine.list_incidents(db_path=db_file)) == 1

    # Different tree is a separate incident.
    s3 = sig(score=0.9, ts="2026-12-14T15:01:10.000Z", rule_id="R001", process_key="h1:200:2000.000")
    roots3 = {s3.signal_id: "root-b"}
    insert_signals([s3], tree_roots=roots3, db_path=db_file)
    assert len(engine.correlate_signals([s3], roots3, db_path=db_file)) == 1
    assert len(engine.list_incidents(db_path=db_file)) == 2

    # Same tree but beyond 5 minute window -> new incident.
    s4 = sig(score=0.9, ts="2026-12-14T15:10:00.000Z", rule_id="R001")
    roots4 = {s4.signal_id: "root-a"}
    insert_signals([s4], tree_roots=roots4, db_path=db_file)
    new_ids = engine.correlate_signals([s4], roots4, db_path=db_file)
    assert len(new_ids) == 1 and new_ids[0] != ids[0]
    assert len(engine.list_incidents(db_path=db_file)) == 3


def test_incident_extension_never_duplicates_and_idle_close(tmp_path: Path) -> None:
    db_file = tmp_path / "db.sqlite"
    db.init_db(db_file)
    s1 = sig(score=0.9, ts="2026-12-14T15:00:00.000Z", rule_id="R001")
    s2 = sig(layer="ioc", score=0.95, ts="2026-12-14T15:00:10.000Z", rule_id="IOC-IP", technique="T1071")
    roots = {s1.signal_id: "root", s2.signal_id: "root"}
    insert_signals([s1, s2], tree_roots=roots, db_path=db_file)
    first_id = engine.correlate_signals([s1], {s1.signal_id: "root"}, db_path=db_file)[0]
    second_id = engine.correlate_signals([s2], {s2.signal_id: "root"}, db_path=db_file)[0]
    assert first_id == second_id
    incident = engine.get_incident(first_id, db_path=db_file)
    assert incident["state"] == "open"
    assert len(incident["signals"]) == 2
    assert incident["techniques"] == ["T1071", "T1505.003"]
    assert "T1071" in incident["summary"]

    # Idle more than 10 minutes -> closed.
    closed = engine.close_idle_incidents("2026-12-14T15:20:00.000Z", db_path=db_file)
    assert closed == 1
    assert engine.get_incident(first_id, db_path=db_file)["state"] == "closed"
    assert engine.list_incidents(state="closed", db_path=db_file)[0]["incident_id"] == first_id


def test_incident_api_detail_lineage_and_auth(db_path: Path) -> None:
    proc = new_event(
        "h1",
        "process_exec",
        ts="2026-12-14T15:00:00.000Z",
        source="auditd",
        process={
            "pid": 100,
            "ppid": 1,
            "start_time": 1000.0,
            "exe": "/lib/systemd/systemd",
            "cmdline": "/sbin/init",
            "user": "root",
            "preexisting": True,
        },
    )
    bash = new_event(
        "h1",
        "process_exec",
        ts="2026-12-14T15:00:01.000Z",
        source="auditd",
        process={
            "pid": 200,
            "ppid": 100,
            "start_time": 2000.0,
            "exe": "/bin/bash",
            "cmdline": "bash",
            "user": "alice",
        },
    )
    db.insert_events([proc, bash], db_path)
    key = f"h1:200:2000.000"
    signal = sig(score=0.9, process_key=key, ts="2026-12-14T15:00:02.000Z")
    insert_signals([signal], tree_roots={signal.signal_id: key}, db_path=db_path)
    incident_id = engine.correlate_signals([signal], {signal.signal_id: key}, db_path=db_path)[0]

    assert client.get("/incidents").status_code == 401
    listed = client.get("/incidents", headers=HEADERS).json()
    assert listed["count"] == 1
    assert listed["incidents"][0]["incident_id"] == incident_id

    detail = client.get(f"/incidents/{incident_id}", headers=HEADERS).json()
    assert detail["lineage"] == "systemd(100) > bash(200)"
    assert detail["signals"][0]["signal_id"] == signal.signal_id
    assert detail["techniques"] == ["T1505.003"]
    assert detail["summary"]
    assert client.get("/incidents/nope", headers=HEADERS).status_code == 404

    signals_api = client.get("/signals", params={"incident_id": incident_id}, headers=HEADERS).json()
    assert signals_api["count"] == 1
