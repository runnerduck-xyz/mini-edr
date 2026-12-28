"""Dashboard smoke tests: import every page, exercise API client + pure helpers."""

from __future__ import annotations

import importlib
import json
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

import httpx
import pytest

from dashboard.client import APIClient
from dashboard.helpers import build_tree_figure, process_label, tree_to_edges
from dashboard.pages import coverage, incidents, ml_view, overview, process_explorer, system_health

KEY = "test-key"


def test_every_page_and_app_imports() -> None:
    for name in [
        "dashboard.app",
        "dashboard.client",
        "dashboard.helpers",
        "dashboard.pages.overview",
        "dashboard.pages.incidents",
        "dashboard.pages.process_explorer",
        "dashboard.pages.coverage",
        "dashboard.pages.ml_view",
        "dashboard.pages.system_health",
    ]:
        module = importlib.import_module(name)
        assert module is not None
    for module in [overview, incidents, process_explorer, coverage, ml_view, system_health]:
        assert callable(module.render)


def test_client_from_env_requires_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("EDR_API_KEY", raising=False)
    with pytest.raises(ValueError, match="EDR_API_KEY"):
        APIClient.from_env()

    monkeypatch.setenv("EDR_API_KEY", KEY)
    monkeypatch.setenv("EDR_BACKEND_URL", "http://example.test:9000")
    client = APIClient.from_env()
    assert client.base_url == "http://example.test:9000"
    client.close()


def test_client_exercises_every_dashboard_endpoint_with_mock_transport() -> None:
    seen: list[tuple[str, str, dict[str, str], str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = unquote(request.url.path)
        seen.append((request.method, path, dict(request.headers), request.content.decode() or None))
        if path == "/health":
            return httpx.Response(200, json={"status": "ok"})
        if path == "/stats":
            return httpx.Response(200, json={"total": 1, "by_host": {}, "by_type": {}})
        if path == "/events":
            return httpx.Response(200, json={"count": 1, "events": [{"event_id": "e1"}]})
        if path == "/signals":
            return httpx.Response(200, json={"count": 1, "signals": [{"signal_id": "s1"}]})
        if path == "/incidents":
            return httpx.Response(200, json={"count": 1, "incidents": [{"incident_id": "i1"}]})
        if path == "/incidents/i1":
            return httpx.Response(200, json={"incident_id": "i1"})
        if path == "/processes":
            return httpx.Response(200, json={"count": 1, "processes": [{"process_key": "h:1:1"}]})
        if path == "/processes/h:1:1":
            return httpx.Response(200, json={"process_key": "h:1:1"})
        if path == "/processes/h:1:1/lineage":
            return httpx.Response(200, json={"lineage": "init(1) > h(1)"})
        if path == "/processes/h:1:1/tree":
            return httpx.Response(200, json={"process": {"process_key": "h:1:1"}, "children": []})
        if path == "/responses":
            return httpx.Response(200, json={"count": 1, "responses": [{"response_id": "r1"}]})
        if path == "/responses/pending":
            return httpx.Response(200, json={"count": 1, "responses": [{"response_id": "r1"}]})
        if path == "/responses/r1/approve":
            return httpx.Response(200, json={"response_id": "r1", "status": "queued"})
        if path == "/heartbeats":
            return httpx.Response(200, json={"count": 1, "heartbeats": [{"host": "host-a"}]})
        return httpx.Response(404, json={"detail": "not found"})

    client = APIClient(
        "http://backend", KEY, transport=httpx.MockTransport(handler)
    )
    assert client.health()["status"] == "ok"
    assert client.stats()["total"] == 1
    assert client.events(limit=10, host="h1") == [{"event_id": "e1"}]
    assert client.signals(layer="ml") == [{"signal_id": "s1"}]
    assert client.incidents(state="open") == [{"incident_id": "i1"}]
    assert client.incident("i1")["incident_id"] == "i1"
    assert client.processes(host="h1") == [{"process_key": "h:1:1"}]
    assert client.process("h:1:1")["process_key"] == "h:1:1"
    assert client.lineage("h:1:1")["lineage"].startswith("init")
    assert client.tree("h:1:1")["process"]["process_key"] == "h:1:1"
    assert client.responses(incident_id="i1") == [{"response_id": "r1"}]
    assert client.pending_responses(host="h1") == [{"response_id": "r1"}]
    assert client.approve_response("r1")["status"] == "queued"
    assert client.heartbeats(host="host-a") == [{"host": "host-a"}]

    assert all(header.get("x-api-key") == KEY for _, _, header, _ in seen)
    # Query params on /events are sent; they are checked in detail in the next test.
    event_request = next(item for item in seen if item[1] == "/events")
    assert event_request[0] == "GET"
    approve_payload = next(item[3] for item in seen if item[1] == "/responses/r1/approve")
    assert json.loads(approve_payload or "{}") == {"approver": "dashboard"}
    client.close()


def test_client_query_params_and_http_errors() -> None:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        if request.url.path == "/incidents/nope":
            return httpx.Response(404, json={"detail": "incident not found"})
        return httpx.Response(200, json={"events": [], "signals": [], "incidents": []})

    client = APIClient("http://backend", KEY, transport=httpx.MockTransport(handler))
    client.events(limit=5, host="h1")
    client.signals(layer="ml", limit=7)
    client.incidents(state="open")
    assert captured[0].url.params["limit"] == "5"
    assert captured[0].url.params["host"] == "h1"
    assert captured[1].url.params["layer"] == "ml"
    assert captured[2].url.params["state"] == "open"
    with pytest.raises(httpx.HTTPStatusError):
        client.incident("nope")
    client.close()


def test_overview_helpers() -> None:
    events = [
        {"ts": "2026-12-27T10:00:01.000Z"},
        {"ts": "2026-12-27T10:00:59.000Z"},
        {"ts": "2026-12-27T10:01:02.000Z"},
    ]
    assert overview.events_per_minute(events) == [
        {"minute": "2026-12-27T10:00Z", "events": 2},
        {"minute": "2026-12-27T10:01Z", "events": 1},
    ]
    stats = {"total": 3, "first_ts": "2026-12-27T10:00:00.000Z", "last_ts": "2026-12-27T10:02:00.000Z"}
    assert overview.event_rate_per_minute(stats) == 1.5
    assert overview.latest_heartbeat([{"last_seen": "2026-12-27T10:00:00.000Z"}, {"last_seen": "2026-12-27T10:05:00.000Z"}]) == "2026-12-27T10:05:00.000Z"
    assert overview.latest_heartbeat([]) is None


def test_incident_and_tree_helpers() -> None:
    signals = [
        {"signal_id": "s2", "ts": "2026-12-27T10:00:02.000Z", "layer": "ioc", "score": 0.95, "reason": "bad ip"},
        {"signal_id": "s1", "ts": "2026-12-27T10:00:01.000Z", "layer": "rule", "score": 0.8, "reason": "rule"},
    ]
    rows = incidents.signal_timeline_rows(signals)
    assert [r["layer"] for r in rows] == ["rule", "ioc"]
    assert incidents.signal_timeline_figure(signals).data
    responses = incidents.response_rows(
        [{"response_id": "r1", "action": "kill_process", "target": "t", "status": "pending_approval"}]
    )
    assert responses[0]["response_id"] == "r1" and responses[0]["status"] == "pending_approval"
    assert incidents.would_have_contained({"would_have_contained": 2}) == 2
    assert incidents.would_have_contained({}) == 0

    tree = {
        "process": {"process_key": "h:1:1", "pid": 1, "exe": "/sbin/init"},
        "children": [
            {
                "process": {"process_key": "h:2:2", "pid": 2, "exe": "/bin/bash"},
                "children": [],
            }
        ],
    }
    nodes, edges = tree_to_edges(tree)
    assert len(nodes) == 2 and edges == [("h:1:1", "h:2:2")]
    assert process_label(nodes[1]) == "bash(2)"
    fig = build_tree_figure(tree)
    assert len(fig.data) == 2
    assert build_tree_figure(None).data == ()


def test_process_explorer_filter() -> None:
    rows = [
        {"process_key": "h:1:1", "host": "h", "pid": 1, "exe": "/bin/bash", "cmdline": "bash -i", "user": "alice"},
        {"process_key": "h:2:2", "host": "h", "pid": 2, "exe": "/usr/bin/curl", "cmdline": "curl http://x", "user": "bob"},
    ]
    assert process_explorer.filter_processes(rows, "") == rows
    assert [r["pid"] for r in process_explorer.filter_processes(rows, "CURL")] == [2]
    assert [r["pid"] for r in process_explorer.filter_processes(rows, "alice")] == [1]
    assert process_explorer.filter_processes(rows, "missing") == []


def test_coverage_matrix_and_heatmap() -> None:
    signals = [
        {"technique_id": "T1059", "layer": "rule"},
        {"technique_id": "T1059", "layer": "rule"},
        {"technique_id": "T1059", "layer": "chain"},
        {"technique_id": None, "layer": "ml"},
    ]
    matrix = coverage.coverage_matrix(signals)
    assert matrix.loc["T1059", "rule"] == 2
    assert matrix.loc["T1059", "chain"] == 1
    assert matrix.loc["unmapped", "ml"] == 1
    assert coverage.coverage_matrix([]).empty
    assert coverage.coverage_heatmap(matrix).data


def test_ml_view_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    signals = [{"score": 0.91}, {"score": 0.95}, {"score": 0.7}]
    summary = ml_view.score_summary(signals, 0.9)
    assert summary == {"count": 3, "above": 2, "below": 1, "mean": 0.8533, "min": 0.7, "max": 0.95}
    assert ml_view.score_summary([], 0.9)["count"] == 0
    assert ml_view.score_histogram(signals, 0.9).data
    monkeypatch.delenv("EDR_ML_THRESHOLD", raising=False)
    assert ml_view.ml_threshold() == 0.995
    monkeypatch.setenv("EDR_ML_THRESHOLD", "0.8")
    assert ml_view.ml_threshold() == 0.8
    monkeypatch.setenv("EDR_ML_THRESHOLD", "bad")
    assert ml_view.ml_threshold() == 0.995


def test_system_health_heartbeat_rows() -> None:
    now = datetime(2026, 12, 27, 10, 10, 0, tzinfo=timezone.utc)
    rows = system_health.heartbeat_rows(
        [
            {
                "host": "fresh",
                "last_seen": "2026-12-27T10:09:30.000Z",
                "event_rate": 4.2,
                "spool_size": 128,
                "sensor_stats": {"NetSensor": {"seen": 2}},
            },
            {"host": "stale", "last_seen": "2026-12-27T10:00:00.000Z", "event_rate": 0},
        ],
        now=now,
        stale_seconds=90,
    )
    by_host = {row["host"]: row for row in rows}
    assert by_host["fresh"]["age_seconds"] == 30.0 and by_host["fresh"]["healthy"] is True
    assert by_host["stale"]["age_seconds"] == 600.0 and by_host["stale"]["healthy"] is False
    assert by_host["fresh"]["sensor_stats"] == {"NetSensor": {"seen": 2}}
