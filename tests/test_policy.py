"""Response policy: risk classes, action selection, allowlist, approval and logging."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from backend.api.main import app
from backend.policy import engine
from backend.policy.allowlist import Allowlist, load_allowlist, parse_allowlist
from backend.policy import store as response_store
from backend.storage import db

API_KEY = "test-key"
HEADERS = {"X-API-Key": API_KEY}
client = TestClient(app)


def signal(
    *,
    layer: str = "rule",
    score: float = 0.9,
    rule_id: str = "R-TEST",
    process_key: str = "host-a:1234:1000.000",
) -> dict[str, Any]:
    return {
        "signal_id": f"sig-{layer}-{score}-{rule_id}",
        "layer": layer,
        "rule_id": rule_id,
        "host": "host-a",
        "ts": "2026-12-27T10:00:00.000Z",
        "process_key": process_key,
        "score": score,
        "technique_id": "T1059",
        "reason": "test signal",
        "evidence_event_ids": ["evt-1"],
    }


def make_incident(
    signals: list[dict[str, Any]],
    *,
    risk: float = 0.9,
    incident_id: str = "inc-1",
    state: str = "open",
) -> dict[str, Any]:
    return {
        "incident_id": incident_id,
        "host": "host-a",
        "tree_root": "host-a:1000:1000.000",
        "first_ts": "2026-12-27T10:00:00.000Z",
        "last_ts": "2026-12-27T10:00:00.000Z",
        "process_keys": sorted({s["process_key"] for s in signals}),
        "signals": signals,
        "risk_score": risk,
        "techniques": sorted({s["technique_id"] for s in signals if s.get("technique_id")}),
        "summary": "test incident",
        "state": state,
        "created_ts": "2026-12-27T10:00:00.000Z",
        "updated_ts": "2026-12-27T10:00:00.000Z",
    }


def insert_incident(db_path: Path, incident: dict[str, Any]) -> None:
    from backend.correlation.store import write_incident

    with db.connect_db(db_path) as conn:
        write_incident(conn, incident)


def insert_process(
    db_path: Path,
    *,
    process_key: str = "host-a:1234:1000.000",
    exe: str = "/tmp/payload",
    user: str = "alice",
    sha256: str | None = "a" * 64,
) -> None:
    with db.connect_db(db_path) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO processes "
            "(process_key, host, pid, ppid, start_time, exe, cmdline, user, exe_sha256, "
            "first_seen_ts, last_seen_ts, source) "
            "VALUES (?, 'host-a', 1234, 1, 1000.0, ?, ?, ?, ?, "
            "'2026-12-27T10:00:00.000Z', '2026-12-27T10:00:00.000Z', 'psutil')",
            (process_key, exe, exe, user, sha256),
        )


def test_classify_thresholds() -> None:
    assert engine.classify_incident(make_incident([signal()], risk=0.39)) == "log"
    assert engine.classify_incident(make_incident([signal()], risk=0.40)) == "alert"
    assert engine.classify_incident(make_incident([signal()], risk=0.74)) == "alert"
    # >= 0.75 needs two distinct layers or a chain signal.
    assert engine.classify_incident(make_incident([signal(layer="rule")], risk=0.76)) == "alert"
    assert engine.classify_incident(make_incident([signal(layer="rule"), signal(layer="ioc")], risk=0.76)) == "respond"
    assert engine.classify_incident(make_incident([signal(layer="chain")], risk=0.75)) == "respond"


def test_propose_actions_kill_quarantine_and_isolate_conditions() -> None:
    incident = make_incident(
        [signal(layer="rule", score=0.8), signal(layer="ioc", score=0.95), signal(layer="chain", score=0.9)],
        risk=0.97,
    )
    row = {"exe": "/tmp/payload", "user": "alice", "exe_sha256": "b" * 64}
    actions = engine.propose_actions(incident, process_row=row, config={})
    by_action = {a["action"]: a for a in actions}
    assert set(by_action) == {"kill_process", "quarantine_file", "isolate_host"}
    assert by_action["kill_process"]["params"]["pid"] == 1234
    assert by_action["kill_process"]["params"]["start_time"] == 1000.0
    assert by_action["kill_process"]["params"]["exe"] == "/tmp/payload"
    assert by_action["quarantine_file"]["target"] == "/tmp/payload"
    assert by_action["isolate_host"]["params"]["revert_minutes"] == 10.0

    low_risk = dict(incident, risk_score=0.94)
    assert "isolate_host" not in {a["action"] for a in engine.propose_actions(low_risk, process_row=row, config={})}
    few_signals = make_incident(incident["signals"][:2], risk=0.97)
    assert "isolate_host" not in {a["action"] for a in engine.propose_actions(few_signals, process_row=row, config={})}


def test_quarantine_only_for_tmp_class_exe_with_hash() -> None:
    incident = make_incident([signal()], risk=0.9)
    for exe, sha in [("/usr/bin/tool", "c" * 64), ("/tmp/payload", None), ("/tmp/payload", "")]:
        actions = engine.propose_actions(
            incident, process_row={"exe": exe, "user": "alice", "exe_sha256": sha}, config={}
        )
        assert {a["action"] for a in actions} == {"kill_process"}


def test_is_tmp_path_handles_prefix_safely() -> None:
    assert engine.is_tmp_path("/tmp/a")
    assert engine.is_tmp_path("/var/tmp/x")
    assert not engine.is_tmp_path("/tmp")
    assert not engine.is_tmp_path("/tmp_evil/a")
    assert not engine.is_tmp_path(None)
    # Windows separators (demo/notebook runs on Windows) are normalized too.
    assert engine.is_tmp_path(r"C:\Users\demo\tmp_dir\payload.bin", [r"C:\Users\demo\tmp_dir"])
    assert engine.is_tmp_path("C:/Users/demo/tmp_dir/payload.bin", [r"C:\Users\demo\tmp_dir"])
    assert not engine.is_tmp_path(r"C:\Users\demo\tmp_dir_evil\payload.bin", [r"C:\Users\demo\tmp_dir"])
    assert not engine.is_tmp_path(r"C:\Users\demo\tmp_dir", [r"C:\Users\demo\tmp_dir"])


def test_allowlist_parsing_and_matching(tmp_path: Path) -> None:
    assert load_allowlist(tmp_path / "missing.yml") == Allowlist()
    allow = parse_allowlist({"exe_globs": ["/usr/bin/*", "backup.sh"], "users": ["root"], "rule_ids": ["R-INFO"]})
    assert allow.exe_matches("/usr/bin/apt")
    assert allow.exe_matches("/opt/tools/backup.sh")
    # A basename pattern matches that executable name in any directory.
    assert allow.exe_matches("/tmp/backup.sh")
    assert not allow.exe_matches("/tmp/other.sh")
    assert allow.user_matches("root")
    assert not allow.user_matches("alice")
    assert allow.rule_ids_match(["R-INFO"])
    assert not allow.rule_ids_match(["R-INFO", "R-BAD"])
    with pytest.raises(ValueError, match="unknown keys"):
        parse_allowlist({"exes": ["*"]})


def test_allowlist_yaml_file_is_loaded(tmp_path: Path) -> None:
    path = tmp_path / "allowlist.yml"
    path.write_text("exe_globs:\n  - '/usr/bin/*'\nusers:\n  - root\nrule_ids:\n  - R-INFO\n", encoding="utf-8")
    allow = load_allowlist(path)
    assert allow.exe_globs == ("/usr/bin/*",)
    assert allow.users == ("root",)
    assert allow.rule_ids == ("R-INFO",)


def test_apply_policy_creates_pending_actions_in_approval_mode(db_path: Path) -> None:
    insert_process(db_path)
    insert_incident(db_path, make_incident([signal(layer="rule"), signal(layer="ioc")], risk=0.8))
    cfg = {"response_mode": "approval", "allowlist_file": str(db_path.parent / "none.yml")}

    created = engine.apply_policy_for_incidents(["inc-1"], db_path=db_path, config=cfg)

    rows = response_store.list_responses(incident_id="inc-1", db_path=db_path)
    assert len(created) == 2
    assert {r["action"] for r in rows} == {"kill_process", "quarantine_file"}
    assert all(r["status"] == "pending_approval" for r in rows)
    assert all("Policy respond" in r["reason"] for r in rows)
    # Re-evaluation is idempotent (deterministic ids).
    assert engine.apply_policy_for_incidents(["inc-1"], db_path=db_path, config=cfg) == []
    assert len(response_store.list_responses(incident_id="inc-1", db_path=db_path)) == 2


def test_apply_policy_auto_mode_queues_actions(db_path: Path) -> None:
    insert_process(db_path)
    insert_incident(db_path, make_incident([signal(layer="chain")], risk=0.9))
    cfg = {"response_mode": "auto", "allowlist_file": str(db_path.parent / "none.yml")}

    engine.apply_policy_for_incidents(["inc-1"], db_path=db_path, config=cfg)

    rows = response_store.list_responses(incident_id="inc-1", db_path=db_path)
    assert {r["action"] for r in rows} == {"kill_process", "quarantine_file"}
    assert all(r["status"] == "queued" for r in rows)


def test_allowlist_suppresses_actions_by_exe_user_and_rule(db_path: Path) -> None:
    insert_process(db_path, exe="/tmp/payload", user="alice")
    insert_incident(db_path, make_incident([signal(layer="rule"), signal(layer="ioc")], risk=0.8))
    path = db_path.parent / "allow.yml"
    path.write_text("exe_globs:\n  - payload\n", encoding="utf-8")

    engine.apply_policy_for_incidents(
        ["inc-1"], db_path=db_path, config={"response_mode": "auto", "allowlist_file": str(path)}
    )
    rows = response_store.list_responses(incident_id="inc-1", db_path=db_path)
    assert all(r["status"] == "suppressed" for r in rows)
    assert all("suppressed: allowlist exe glob match" in r["reason"] for r in rows)


def test_allowlist_suppresses_by_user(db_path: Path) -> None:
    insert_process(db_path, user="backup")
    insert_incident(db_path, make_incident([signal(layer="chain")], risk=0.9))
    path = db_path.parent / "allow.yml"
    path.write_text("users:\n  - backup\n", encoding="utf-8")
    engine.apply_policy_for_incidents(
        ["inc-1"], db_path=db_path, config={"response_mode": "auto", "allowlist_file": str(path)}
    )
    rows = response_store.list_responses(incident_id="inc-1", db_path=db_path)
    assert rows and all(r["status"] == "suppressed" for r in rows)
    assert all("allowlist user match: backup" in r["reason"] for r in rows)


def test_allowlist_user_and_rule_id_db_round_trip(db_path: Path) -> None:
    insert_process(db_path, user="alice")
    insert_incident(db_path, make_incident([signal(layer="chain", rule_id="C-OK")], risk=0.9))
    path = db_path.parent / "allow.yml"
    path.write_text("users: [backup]\nrule_ids: [C-OK]\n", encoding="utf-8")
    engine.apply_policy_for_incidents(
        ["inc-1"], db_path=db_path, config={"response_mode": "auto", "allowlist_file": str(path)}
    )
    rows = response_store.list_responses(incident_id="inc-1", db_path=db_path)
    assert rows and all(r["status"] == "suppressed" for r in rows)
    assert all("allowlist rule_id match" in r["reason"] for r in rows)


def test_policy_ignores_non_respond_incidents_and_closed(db_path: Path) -> None:
    insert_process(db_path)
    insert_incident(db_path, make_incident([signal(layer="rule")], risk=0.2, incident_id="low"))
    insert_incident(
        db_path,
        make_incident([signal(layer="chain")], risk=0.9, incident_id="closed", state="closed"),
    )
    cfg = {"response_mode": "auto", "allowlist_file": str(db_path.parent / "none.yml")}
    assert engine.apply_policy_for_incidents(["low", "closed"], db_path=db_path, config=cfg) == []
    assert response_store.list_responses(db_path=db_path) == []


def test_approval_and_command_polling_http_flow(db_path: Path) -> None:
    insert_process(db_path)
    insert_incident(db_path, make_incident([signal(layer="chain")], risk=0.9))
    cfg = {"response_mode": "approval", "allowlist_file": str(db_path.parent / "none.yml")}
    engine.apply_policy_for_incidents(["inc-1"], db_path=db_path, config=cfg)

    pending = client.get("/responses/pending", headers=HEADERS)
    assert pending.status_code == 200
    assert pending.json()["count"] == 2
    response_id = pending.json()["responses"][0]["response_id"]

    assert client.get("/responses/pending").status_code == 401
    approved = client.post(f"/responses/{response_id}/approve", json={"approver": "tester"}, headers=HEADERS)
    assert approved.status_code == 200
    assert approved.json()["status"] == "queued"
    # Cannot approve twice.
    assert client.post(f"/responses/{response_id}/approve", headers=HEADERS).status_code == 409

    commands = client.get("/commands", params={"host": "host-a"}, headers=HEADERS).json()
    assert commands["count"] == 1
    assert commands["commands"][0]["response_id"] == response_id
    assert commands["commands"][0]["status"] == "dispatched"
    # Polling again does not hand out the same command.
    assert client.get("/commands", params={"host": "host-a"}, headers=HEADERS).json()["count"] == 0

    result = client.post(
        f"/responses/{response_id}/result",
        json={"status": "dry_run", "result": {"success": True, "dry_run": True, "detail": "would kill"}},
        headers=HEADERS,
    )
    assert result.status_code == 200
    assert result.json()["status"] == "dry_run"
    assert result.json()["completed_ts"] is not None
    listed = client.get("/responses", params={"status": "dry_run"}, headers=HEADERS).json()
    assert listed["count"] == 1
    incident = client.get("/incidents/inc-1", headers=HEADERS).json()
    # Dry-run is a simulation: record it and show what would have happened,
    # but never transition the incident to contained.
    assert incident["state"] == "open"
    assert incident["would_have_contained"] == 1
    assert incident["simulated_actions"][0]["action"] in {"kill_process", "quarantine_file"}


def test_dry_run_does_not_contain_but_completed_does(db_path: Path) -> None:
    insert_process(db_path)
    insert_incident(db_path, make_incident([signal(layer="chain")], risk=0.9))
    cfg = {"response_mode": "auto", "allowlist_file": str(db_path.parent / "none.yml")}
    engine.apply_policy_for_incidents(["inc-1"], db_path=db_path, config=cfg)
    responses = response_store.list_responses(incident_id="inc-1", db_path=db_path)
    assert len(responses) == 2

    first, second = responses
    dry = client.post(
        f"/responses/{first['response_id']}/result",
        json={"status": "dry_run", "result": {"success": True, "dry_run": True, "action": first["action"]}},
        headers=HEADERS,
    )
    assert dry.status_code == 200 and dry.json()["status"] == "dry_run"
    detail = client.get("/incidents/inc-1", headers=HEADERS).json()
    assert detail["state"] == "open"
    assert detail["would_have_contained"] == 1
    assert detail["simulated_actions"][0]["response_id"] == first["response_id"]

    done = client.post(
        f"/responses/{second['response_id']}/result",
        json={"status": "completed", "result": {"success": True, "dry_run": False, "action": second["action"]}},
        headers=HEADERS,
    )
    assert done.status_code == 200 and done.json()["status"] == "completed"
    detail = client.get("/incidents/inc-1", headers=HEADERS).json()
    assert detail["state"] == "contained"
    assert detail["would_have_contained"] == 1


def test_http_result_infers_status_and_rejects_bad_status(db_path: Path) -> None:
    with db.connect_db(db_path) as conn:
        row, _ = response_store.create_response(
            conn,
            incident_id="inc-1",
            host="host-a",
            action="kill_process",
            target="host-a:1:1.000",
            params={},
            status="queued",
            reason="test",
        )
    rid = row["response_id"]
    ok = client.post(f"/responses/{rid}/result", json={"result": {"success": True}}, headers=HEADERS)
    assert ok.status_code == 200 and ok.json()["status"] == "completed"
    bad = client.post(f"/responses/{rid}/result", json={"status": "weird", "result": {}}, headers=HEADERS)
    assert bad.status_code == 400
    assert client.get("/responses/nope", headers=HEADERS).status_code == 404
    assert client.post("/responses/nope/result", json={}, headers=HEADERS).status_code == 404


def test_response_endpoints_require_api_key(db_path: Path) -> None:
    for method, path in [
        ("get", "/responses"),
        ("get", "/responses/pending"),
        ("get", "/commands?host=h"),
        ("post", "/responses/x/approve"),
        ("post", "/responses/x/result"),
    ]:
        response = getattr(client, method)(path)
        assert response.status_code == 401


def test_demo_s10_runs_in_dry_run(capsys: pytest.CaptureFixture[str]) -> None:
    from scripts.demo_s10 import main as demo_main

    assert demo_main() == 0
    out = capsys.readouterr().out
    assert "1) policy class: respond" in out
    assert "2) actions waiting for approval: 3" in out
    assert "5) response log statuses:" in out
    # Responder dry-run only: nothing is ever enforced/completed.
    assert "dry_run" in out
    assert "'completed'" not in out
    assert "would isolate host" in out
