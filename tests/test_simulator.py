"""Synthetic simulator tests: deterministic, schema-valid, labeled streams."""

from __future__ import annotations

from eval.simulator import (
    ATTACK_SCENARIOS,
    BENIGN_PROFILES,
    SYNTHETIC_HOST,
    events_only,
    generate_labeled_events,
    write_jsonl,
)


def test_seed_is_deterministic_and_different_seed_differs() -> None:
    a = generate_labeled_events(seed=7, n_benign_sessions=3, n_attack_sessions=4)
    b = generate_labeled_events(seed=7, n_benign_sessions=3, n_attack_sessions=4)
    c = generate_labeled_events(seed=8, n_benign_sessions=3, n_attack_sessions=4)

    assert [i.event.model_dump() for i in a] == [i.event.model_dump() for i in b]
    assert [i.event.event_id for i in a] != [i.event.event_id for i in c]


def test_stream_has_labels_profiles_scenarios_and_ordered_events() -> None:
    items = generate_labeled_events(seed=1, n_benign_sessions=6, n_attack_sessions=8)
    assert items
    assert {i.label for i in items} == {"benign", "attack"}
    benign_scenarios = {i.scenario for i in items if i.label == "benign"}
    assert benign_scenarios == {f"benign:{p}" for p in BENIGN_PROFILES}
    attack_scenarios = {i.scenario for i in items if i.label == "attack"}
    assert attack_scenarios == set(ATTACK_SCENARIOS)
    assert all(i.host == SYNTHETIC_HOST for i in items)
    timestamps = [i.event.ts for i in items]
    assert timestamps == sorted(timestamps)
    events = events_only(items)
    assert all(ev.host and ev.ts and ev.event_id for ev in events)
    assert any(ev.type == "net_connect" for ev in events)
    assert any(ev.type == "file_change" for ev in events)


def test_write_jsonl(tmp_path) -> None:
    items = generate_labeled_events(seed=2, n_benign_sessions=1, n_attack_sessions=1)
    target = write_jsonl(items, tmp_path / "stream.jsonl")
    lines = target.read_text().splitlines()
    assert len(lines) == len(items)
    assert '"label": "benign"' in lines[0]
