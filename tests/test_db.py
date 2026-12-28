"""SQLite storage: idempotent inserts, flattening, filters, stats, WAL + indexes."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

from agent.schema import Event, event_process_key, make_process_key, new_event
from backend.storage import db


def make_event(
    *,
    host: str = "host-a",
    pid: int = 100,
    start_time: float = 1000.0,
    exe: str = "/bin/true",
    ts: str | None = None,
    kind: str = "process",
) -> Event:
    if kind == "process":
        event = new_event(
            host,
            "process_exec",
            process={"pid": pid, "ppid": 1, "start_time": start_time, "exe": exe, "cmdline": exe},
        )
    else:
        event = new_event(
            host,
            "net_connect",
            net={
                "pid": pid,
                "process_start_time": start_time,
                "src_ip": "10.0.0.1",
                "src_port": 51234,
                "dst_ip": "93.184.216.34",
                "dst_port": 443,
                "proto": "tcp",
                "direction": "outbound",
            },
        )
    if ts is not None:
        event = Event.model_validate({**event.model_dump(), "ts": ts})
    return event


def test_insert_and_duplicates(db_path: Path) -> None:
    a, b, c = make_event(pid=1), make_event(pid=2), make_event(pid=3)

    assert db.insert_events([a, b], db_path) == (2, 0)
    # Retry: same two events plus one new one.
    assert db.insert_events([a, b, c], db_path) == (1, 2)
    assert db.count_events(db_path) == 3


def test_insert_empty_is_a_noop(db_path: Path) -> None:
    assert db.insert_events([], db_path) == (0, 0)
    assert db.count_events(db_path) == 0


def test_flattened_columns_and_raw_json(db_path: Path) -> None:
    process_event = make_event(pid=42, exe="/usr/bin/curl")
    net_event = make_event(pid=42, kind="net")
    db.insert_events([process_event, net_event], db_path)

    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        rows = {row["type"]: row for row in conn.execute("SELECT * FROM events")}

    proc = rows["process_exec"]
    assert proc["host"] == "host-a"
    assert proc["process_key"] == make_process_key("host-a", 42, 1000.0)
    assert (proc["pid"], proc["ppid"], proc["exe"], proc["cmdline"]) == (42, 1, "/usr/bin/curl", "/usr/bin/curl")
    assert proc["dst_ip"] is None and proc["dst_port"] is None
    assert Event.model_validate_json(proc["raw_json"]).event_id == process_event.event_id

    net = rows["net_connect"]
    assert net["process_key"] == make_process_key("host-a", 42, 1000.0)
    assert (net["pid"], net["dst_ip"], net["dst_port"]) == (42, "93.184.216.34", 443)
    assert net["exe"] is None  # a net event does not carry the exe
    assert Event.model_validate_json(net["raw_json"]).net is not None


def test_query_filters_order_and_limit(db_path: Path) -> None:
    events = [
        make_event(host="h1", pid=1, ts="2026-12-14T15:00:00.000Z"),
        make_event(host="h1", pid=2, ts="2026-12-14T15:00:05.000Z"),
        make_event(host="h2", pid=3, ts="2026-12-14T15:00:10.000Z"),
        make_event(host="h2", pid=4, ts="2026-12-14T15:00:15.000Z", kind="net"),
    ]
    db.insert_events(events, db_path)

    assert [r["pid"] for r in db.query_events(host="h1", db_path=db_path)] == [1, 2]
    assert [r["pid"] for r in db.query_events(type="net_connect", db_path=db_path)] == [4]
    assert [r["pid"] for r in db.query_events(host="h2", db_path=db_path)] == [3, 4]
    assert [r["pid"] for r in db.query_events(limit=2, db_path=db_path)] == [1, 2]
    assert [
        r["pid"]
        for r in db.query_events(since="2026-12-14T15:00:05.000Z", db_path=db_path)
    ] == [2, 3, 4]
    assert [
        r["pid"]
        for r in db.query_events(until="2026-12-14T15:00:10.000Z", db_path=db_path)
    ] == [1, 2, 3]
    assert [
        r["pid"]
        for r in db.query_events(since="2026-12-14T15:00:05.000Z", until="2026-12-14T15:00:10.000Z", db_path=db_path)
    ] == [2, 3]

    key = make_process_key("h2", 4, 1000.0)
    assert [r["pid"] for r in db.query_events(process_key=key, db_path=db_path)] == [4]
    # Result rows are plain dicts with the flattened columns.
    assert set(db.query_events(limit=1, db_path=db_path)[0]) == set(db.EVENT_COLUMNS)


def test_stats(db_path: Path) -> None:
    db.insert_events(
        [
            make_event(host="h1", pid=1, ts="2026-12-14T15:00:00.000Z"),
            make_event(host="h1", pid=2, ts="2026-12-14T15:00:05.000Z"),
            make_event(host="h2", pid=3, ts="2026-12-14T15:00:10.000Z", kind="net"),
        ],
        db_path,
    )

    result = db.stats(db_path)

    assert result == {
        "total": 3,
        "by_type": {"process_exec": 2, "net_connect": 1},
        "by_host": {"h1": 2, "h2": 1},
        "first_ts": "2026-12-14T15:00:00.000Z",
        "last_ts": "2026-12-14T15:00:10.000Z",
    }


def test_stats_on_empty_db(db_path: Path) -> None:
    assert db.stats(db_path) == {
        "total": 0,
        "by_type": {},
        "by_host": {},
        "first_ts": None,
        "last_ts": None,
    }


def test_wal_mode_and_indexes(db_path: Path) -> None:
    with closing(sqlite3.connect(db_path)) as conn:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        indexes = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'")
        }

    assert mode.lower() == "wal"
    for column in db.INDEXED_COLUMNS:
        assert f"idx_events_{column}" in indexes


def test_event_process_key_helper() -> None:
    process_event = make_event(pid=7, start_time=1234.5)
    net_event = make_event(pid=7, start_time=1234.5, kind="net")
    auth_event = new_event("h", "auth", auth={"user": "root", "method": "ssh", "success": True})

    assert event_process_key(process_event) == "host-a:7:1234.500"
    assert event_process_key(net_event) == "host-a:7:1234.500"
    assert event_process_key(auth_event) is None


def test_source_is_stored_and_queryable(db_path: Path) -> None:
    event = new_event(
        "host-a",
        "process_exec",
        source="auditd",
        process={"pid": 9, "ppid": 1, "start_time": 10.0, "exe": "/bin/ls"},
    )
    db.insert_events([event], db_path)

    row = db.query_events(db_path=db_path)[0]
    assert row["source"] == "auditd"


def test_init_db_migrates_old_database_without_losing_rows(tmp_path: Path) -> None:
    old_db = tmp_path / "old.db"
    with closing(sqlite3.connect(old_db)) as conn:
        # Exact M2 (schema 1.0) table: no `source` column.
        conn.execute(
            """
            CREATE TABLE events (
                event_id TEXT PRIMARY KEY, schema_version TEXT NOT NULL,
                host TEXT NOT NULL, ts TEXT NOT NULL, type TEXT NOT NULL,
                process_key TEXT, pid INTEGER, ppid INTEGER, exe TEXT,
                cmdline TEXT, user TEXT, dst_ip TEXT, dst_port INTEGER,
                raw_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO events (event_id, schema_version, host, ts, type, raw_json) "
            "VALUES ('old-id', '1.0', 'host-a', '2026-12-14T15:00:00.000Z', 'process_exec', '{}')"
        )
        conn.commit()

    db.init_db(old_db)

    with closing(sqlite3.connect(old_db)) as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
        old_row = conn.execute("SELECT event_id, source FROM events WHERE event_id='old-id'").fetchone()
    assert "source" in columns
    assert old_row == ("old-id", None)

    # init_db is idempotent and new events can be inserted after migration.
    db.init_db(old_db)
    new_event_row = make_event(pid=7)
    assert db.insert_events([new_event_row], old_db) == (1, 0)
    assert db.count_events(old_db) == 2
