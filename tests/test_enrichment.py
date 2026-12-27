"""S4 enrichment tests: processes table, parent resolution, lineage, tree, rebuild, API."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from agent.schema import Event, make_process_key, new_event
from backend.api.main import app
from backend.enrichment import processes as enr
from backend.enrichment.rebuild import rebuild_processes
from backend.enrichment.process_table import PROCESS_COLUMNS
from backend.storage import db

API_KEY = "test-key"
HEADERS = {"X-API-Key": API_KEY}
client = TestClient(app)


def pe(
    *,
    host: str = "h1",
    pid: int = 10,
    ppid: int = 1,
    start: float = 100.0,
    exe: str = "/usr/bin/bash",
    cmdline: str | None = None,
    ts: str = "2026-12-14T15:00:00.000Z",
    source: str = "psutil",
    preexisting: bool = False,
) -> Event:
    return Event.model_validate(
        new_event(
            host,
            "process_exec",
            ts=ts,
            source=source,
            process={
                "pid": pid,
                "ppid": ppid,
                "start_time": start,
                "exe": exe,
                "cmdline": cmdline or exe,
                "user": "alice",
                "preexisting": preexisting,
            },
        ).model_dump(mode="json")
    )


def key(host: str, pid: int, start: float) -> str:
    return make_process_key(host, pid, start)


def test_processes_table_upsert_and_duplicate_events(db_path: Path) -> None:
    first = pe(pid=10, ppid=1, start=10.0, exe="/bin/sh", ts="2026-12-14T15:00:00.000Z")
    second = pe(pid=10, ppid=5, start=10.0, exe="/bin/bash", ts="2026-12-14T15:00:05.000Z")

    assert db.insert_events([first, second], db_path) == (2, 0)
    assert db.insert_events([first], db_path) == (0, 1)  # duplicate must not bump count

    row = enr.get_process(key("h1", 10, 10.0), db_path)
    assert row is not None
    assert set(PROCESS_COLUMNS) <= set(row)
    assert row["exe"] == "/bin/bash" and row["ppid"] == 5
    assert row["exec_count"] == 2
    assert row["first_seen_ts"] == "2026-12-14T15:00:00.000Z"
    assert row["last_seen_ts"] == "2026-12-14T15:00:05.000Z"
    # Out-of-order older event must not overwrite newer descriptive fields.
    older = pe(pid=10, ppid=1, start=10.0, exe="/bin/sh", ts="2026-12-14T14:59:00.000Z")
    db.insert_events([older], db_path)
    row = enr.get_process(key("h1", 10, 10.0), db_path)
    assert row["exe"] == "/bin/bash" and row["exec_count"] == 3


def test_pid_reuse_and_same_pid_reexec_resolution(db_path: Path) -> None:
    old_parent = pe(pid=100, start=1000.0, exe="/usr/bin/old", ts="2026-12-14T15:00:00.000Z")
    child1 = pe(pid=200, ppid=100, start=1001.0, exe="/usr/bin/c1", ts="2026-12-14T15:00:01.000Z")
    new_parent = pe(pid=100, start=5000.0, exe="/usr/bin/new", ts="2026-12-14T16:00:00.000Z")
    child2 = pe(pid=201, ppid=100, start=5001.0, exe="/usr/bin/c2", ts="2026-12-14T16:00:01.000Z")
    db.insert_events([old_parent, child1, new_parent, child2], db_path)

    e1 = enr.enrich_event(child1, db_path)
    e2 = enr.enrich_event(child2, db_path)
    assert e1.process is not None and e2.process is not None
    assert e1.ancestors[-1]["exe"] == "/usr/bin/old"
    assert e2.ancestors[-1]["exe"] == "/usr/bin/new"
    assert e1.lineage.endswith("old(100) > c1(200)")
    assert e1.depth == 1 and e1.parent_known is True


def test_out_of_order_arrival_still_resolves_parent(db_path: Path) -> None:
    parent = pe(pid=50, ppid=1, start=200.0, exe="/usr/bin/sshd", ts="2026-12-14T15:00:00.000Z")
    child = pe(pid=60, ppid=50, start=201.0, exe="/usr/bin/bash", ts="2026-12-14T15:00:01.000Z")

    db.insert_events([child], db_path)
    assert enr.enrich_event(child, db_path).parent_known is False
    db.insert_events([parent], db_path)
    enriched = enr.enrich_event(child, db_path)
    assert enriched.parent_known is True
    assert enriched.ancestors[0]["pid"] == 50
    assert enriched.lineage == "sshd(50) > bash(60)"


def test_preexisting_parent_and_lineage_order(db_path: Path) -> None:
    systemd = pe(pid=1, ppid=0, start=1.0, exe="/lib/systemd/systemd", preexisting=True)
    sshd = pe(pid=812, ppid=1, start=100.0, exe="/usr/sbin/sshd", ts="2026-12-14T15:00:01.000Z", source="auditd")
    bash = pe(pid=2201, ppid=812, start=200.0, exe="/bin/bash", ts="2026-12-14T15:00:02.000Z")
    db.insert_events([bash, systemd, sshd], db_path)

    enriched = enr.enrich_event(bash, db_path)
    assert enriched.parent_known is True
    assert [a["pid"] for a in enriched.ancestors] == [1, 812]
    assert enriched.lineage == "systemd(1) > sshd(812) > bash(2201)"
    assert enriched.depth == 2
    assert enriched.process["preexisting"] is False


def test_ppid_one_psutil_is_unknown_parent_but_auditd_can_resolve(db_path: Path) -> None:
    init = pe(pid=1, ppid=0, start=1.0, exe="/sbin/init", preexisting=True)
    orphan = pe(pid=77, ppid=1, start=10.0, exe="/bin/x", source="psutil")
    aud = pe(pid=78, ppid=1, start=11.0, exe="/bin/y", source="auditd",
             ts="2026-12-14T15:00:05.000Z")
    db.insert_events([init, orphan, aud], db_path)

    e_orphan = enr.enrich_event(orphan, db_path)
    assert e_orphan.parent_known is False
    assert e_orphan.ancestors == []
    assert enr.enrich_event(aud, db_path).parent_known is True


def test_resolve_process_for_file_and_unmatched_net(db_path: Path) -> None:
    proc = pe(pid=42, ppid=1, start=300.0, exe="/usr/bin/vim", ts="1970-01-01T00:05:00.000Z")
    db.insert_events([proc], db_path)
    resolved = enr.resolve_process("h1", 42, "1970-01-01T00:05:10.000Z", db_path)
    assert resolved is not None and resolved["process_key"] == key("h1", 42, 300.0)
    # Before the process started there is no owner.
    assert enr.resolve_process("h1", 42, "1970-01-01T00:04:00.000Z", db_path) is None

    file_event = new_event(
        "h1", "file_change", ts="1970-01-01T00:05:10.000Z",
        file={"pid": 42, "path": "/etc/passwd", "op": "modify"},
    )
    enriched = enr.enrich_event(file_event, db_path)
    assert enriched.process is not None and enriched.process["exe"] == "/usr/bin/vim"
    assert enriched.lineage == "vim(42)"


def test_cycle_guard_and_depth_cap(db_path: Path) -> None:
    # Chain of 15 processes: depth is capped at 12.
    events = [pe(pid=1, ppid=0, start=1.0, exe="/sbin/init", preexisting=True, ts="2026-12-14T15:00:00.000Z")]
    for i in range(2, 17):
        events.append(pe(pid=i, ppid=i - 1, start=11.0 + i, exe=f"/bin/p{i}",
                         ts="2026-12-14T15:00:01.000Z"))
    # Cycle pair (same start so each qualifies as parent of the other).
    events.append(pe(pid=500, ppid=501, start=900.0, exe="/bin/a", ts="2026-12-14T15:00:02.000Z"))
    events.append(pe(pid=501, ppid=500, start=900.0, exe="/bin/b", ts="2026-12-14T15:00:02.000Z"))
    db.insert_events(events, db_path)

    deep = enr.enrich_event(events[-3], db_path)
    assert deep.depth <= enr.MAX_DEPTH
    cyc = enr.enrich_event(events[-1], db_path)
    assert cyc.depth <= 1  # parent seen, then cycle stops


def test_rebuild_equals_incremental_and_is_idempotent(db_path: Path) -> None:
    events = [
        pe(pid=1, ppid=0, start=1.0, exe="/sbin/init", preexisting=True, ts="2026-12-14T15:00:00.000Z"),
        pe(pid=10, ppid=1, start=10.0, exe="/bin/sh", ts="2026-12-14T15:00:02.000Z"),
        pe(pid=11, ppid=10, start=11.0, exe="/bin/ls", ts="2026-12-14T15:00:03.000Z"),
        pe(pid=10, ppid=1, start=10.0, exe="/bin/bash", ts="2026-12-14T15:00:04.000Z"),
        pe(pid=12, ppid=11, start=12.0, exe="/bin/cat", ts="2026-12-14T15:00:01.000Z"),
    ]
    db.insert_events(events, db_path)
    before = enr.list_processes(db_path=db_path)

    applied = rebuild_processes(db_path)
    after = enr.list_processes(db_path=db_path)
    assert applied == len(events)
    assert after == before
    rebuild_processes(db_path)
    assert enr.list_processes(db_path=db_path) == before


def test_tree_and_lineage_and_api(db_path: Path) -> None:
    root = pe(pid=1, ppid=0, start=1.0, exe="/lib/systemd/systemd", preexisting=True)
    sshd = pe(pid=10, ppid=1, start=10.0, exe="/usr/sbin/sshd", ts="2026-12-14T15:00:01.000Z", source="auditd")
    bash = pe(pid=11, ppid=10, start=11.0, exe="/bin/bash", ts="2026-12-14T15:00:02.000Z")
    child = pe(pid=12, ppid=11, start=12.0, exe="/bin/sleep", ts="2026-12-14T15:00:03.000Z")
    db.insert_events([root, sshd, bash, child], db_path)

    tree = enr.tree_for(key("h1", 1, 1.0), db_path)
    assert tree is not None
    assert tree["children"][0]["process"]["pid"] == 10
    assert tree["children"][0]["children"][0]["children"][0]["process"]["pid"] == 12

    assert client.get(f"/processes/{key('h1', 12, 12.0)}").status_code == 401
    listed = client.get("/processes", headers=HEADERS).json()
    assert listed["count"] == 4
    one = client.get(f"/processes/{key('h1', 12, 12.0)}", headers=HEADERS).json()
    assert one["exe"] == "/bin/sleep"
    assert client.get("/processes/nope", headers=HEADERS).status_code == 404
    lineage = client.get(f"/processes/{key('h1', 12, 12.0)}/lineage", headers=HEADERS).json()
    assert lineage["lineage"] == "systemd(1) > sshd(10) > bash(11) > sleep(12)"
    assert lineage["depth"] == 3
    tree_api = client.get(f"/processes/{key('h1', 10, 10.0)}/tree", headers=HEADERS).json()
    assert tree_api["process"]["pid"] == 10
    assert client.get("/processes/nope/tree", headers=HEADERS).status_code == 404
    assert client.get("/processes/nope/lineage", headers=HEADERS).status_code == 404

    events_api = client.get("/events?enriched=true", headers=HEADERS).json()
    assert events_api["count"] == 4
    enriched_child = [e for e in events_api["events"] if e["pid"] == 12][0]["enriched"]
    assert enriched_child["lineage"] == "systemd(1) > sshd(10) > bash(11) > sleep(12)"
    assert enriched_child["parent_known"] is True
    assert enriched_child["event"]["type"] == "process_exec"
