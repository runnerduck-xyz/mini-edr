"""Runnable S10 demo: policy -> approval -> command poll -> dry-run result.

Uses a throwaway SQLite database and a throwaway payload file under /tmp; nothing on
the host is killed, quarantined or isolated (the responder is in DRY-RUN mode).

Run: python scripts/demo_s10.py
"""

from __future__ import annotations

import hashlib
import os
import tempfile
import time
from pathlib import Path
from typing import Any

from backend.correlation.store import write_incident
from backend.policy import engine as policy
from backend.policy import store as responses
from backend.storage import db
from agent.responder import execute_command, read_proc_start_time, result_status


def make_signal(layer: str, score: float, process_key: str) -> dict[str, Any]:
    return {
        "signal_id": f"demo-{layer}",
        "layer": layer,
        "rule_id": f"DEMO-{layer.upper()}",
        "host": "demo-host",
        "ts": "2026-12-27T10:00:00.000Z",
        "process_key": process_key,
        "score": score,
        "technique_id": "T1059",
        "reason": f"demo {layer} signal",
        "evidence_event_ids": ["demo-event"],
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="edr-s10-demo-") as tmp:
        root = Path(tmp)
        db_path = root / "demo.db"
        db.init_db(db_path)

        # A fake process whose exe lives in a tmp-class directory and has a sha256.
        payload = root / "payload.bin"
        payload.write_bytes(b"synthetic demo payload")
        sha = hashlib.sha256(payload.read_bytes()).hexdigest()
        # Use this demo process itself so the /proc start-time guard really verifies on
        # Linux; execution stays DRY-RUN, so nothing is killed. On platforms without
        # /proc (Windows) fall back to the current time: the kill dry-run is then
        # refused by the guard, while quarantine/isolate dry-runs still demonstrate
        # the policy, approval and response flow.
        pid = os.getpid()
        start_time = read_proc_start_time(pid)
        if start_time is None:
            start_time = round(time.time(), 3)
            print("note: /proc is not available here; kill_process dry-run will be refused by the guard")
        process_key = f"demo-host:{pid}:{start_time:.3f}"
        with db.connect_db(db_path) as conn:
            conn.execute(
                "INSERT INTO processes (process_key, host, pid, ppid, start_time, exe, "
                "cmdline, user, exe_sha256, first_seen_ts, last_seen_ts, source) "
                "VALUES (?, 'demo-host', ?, 1, ?, ?, ?, 'alice', ?, "
                "'2026-12-27T10:00:00.000Z', '2026-12-27T10:00:00.000Z', 'psutil')",
                (process_key, pid, start_time, str(payload), str(payload), sha),
            )
            signals = [
                make_signal("rule", 0.9, process_key),
                make_signal("ioc", 0.95, process_key),
                make_signal("chain", 1.0, process_key),
            ]
            write_incident(
                conn,
                {
                    "incident_id": "demo-incident",
                    "host": "demo-host",
                    "tree_root": "demo-host:1000:1000.000",
                    "first_ts": "2026-12-27T10:00:00.000Z",
                    "last_ts": "2026-12-27T10:00:00.000Z",
                    "process_keys": [process_key],
                    "signals": signals,
                    "risk_score": 0.99,
                    "techniques": ["T1059"],
                    "summary": "demo incident",
                    "state": "open",
                    "created_ts": "2026-12-27T10:00:00.000Z",
                    "updated_ts": "2026-12-27T10:00:00.000Z",
                },
            )

        cfg = {
            "response_mode": "approval",
            "allowlist_file": str(root / "allowlist.yml"),
            "backend_url": "http://127.0.0.1:8000",
            "quarantine_dir": str(root / "quarantine"),
            "state_dir": str(root / "responder"),
            "tmp_dirs": [str(root)],
            "isolation_minutes": 10,
        }
        print("1) policy class:", policy.classify_incident({
            "risk_score": 0.99, "signals": signals
        }))
        created = policy.apply_policy_for_incidents(
            ["demo-incident"], db_path=db_path, config=cfg
        )
        print("2) actions waiting for approval:", len(created))
        for row in responses.pending_responses(db_path=db_path):
            print("   pending:", row["action"], "->", row["target"])
            approved, error = responses.approve_response(row["response_id"], approver="demo", db_path=db_path)
            assert error is None and approved is not None
        commands = responses.take_commands("demo-host", db_path=db_path)
        print("3) agent polled commands:", [c["action"] for c in commands])
        for command in commands:
            outcome = execute_command(command, cfg, enforce=False, printer=lambda line: print("   nft:", line))
            status = result_status(outcome)
            print("4) dry-run result:", command["action"], f"({status})", "->", outcome["detail"])
            responses.record_result(
                command["response_id"],
                status=status,
                result=outcome,
                detail=outcome["detail"],
                db_path=db_path,
            )
        print("5) response log statuses:", [r["status"] for r in responses.list_responses(db_path=db_path)])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
