"""Synthetic simulator tests: deterministic, schema-valid, labeled streams."""

from __future__ import annotations

from datetime import datetime

from eval.simulator import (
    ATTACK_SCENARIOS,
    BENIGN_PROFILES,
    SYNTHETIC_HOST,
    events_only,
    generate_labeled_events,
    write_jsonl,
)


def _epoch(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def test_seed_is_deterministic_and_different_seed_differs() -> None:
    a = generate_labeled_events(seed=7, n_benign_sessions=3, n_attack_sessions=4)
    b = generate_labeled_events(seed=7, n_benign_sessions=3, n_attack_sessions=4)
    c = generate_labeled_events(seed=8, n_benign_sessions=3, n_attack_sessions=4)

    assert [i.event.model_dump() for i in a] == [i.event.model_dump() for i in b]
    assert [i.event.event_id for i in a] != [i.event.event_id for i in c]


def test_stream_has_labels_profiles_scenarios_and_ordered_events() -> None:
    items = generate_labeled_events(
        seed=1, n_benign_sessions=6, n_attack_sessions=len(ATTACK_SCENARIOS)
    )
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


def test_placeholders_are_expanded_per_session() -> None:
    items = generate_labeled_events(
        seed=3, n_benign_sessions=12, n_attack_sessions=len(ATTACK_SCENARIOS)
    )
    for item in items:
        event = item.event
        texts: list[str] = []
        if event.process is not None:
            texts.extend([event.process.cmdline, event.process.exe])
        if event.file is not None:
            texts.append(event.file.path)
        for text in texts:
            assert "{HOME}" not in text and "{WORKDIR}" not in text, (item.scenario, text)
            assert "{{" not in text, (item.scenario, text)
            if item.label == "benign":
                assert "/tmp/" not in text and "/dev/shm/" not in text, (item.scenario, text)


def test_benign_profiles_use_distinct_users_and_catalog_commands() -> None:
    items = generate_labeled_events(seed=5, n_benign_sessions=9, n_attack_sessions=0)
    users_by_profile: dict[str, set[str]] = {}
    for item in items:
        if item.event.process is None:
            continue
        users_by_profile.setdefault(item.scenario, set()).add(item.event.process.user or "")
    assert set(users_by_profile) == {f"benign:{p}" for p in BENIGN_PROFILES}
    # More than one user across office-user sessions (session-index based rotation).
    assert len(users_by_profile["benign:office-user"]) >= 2
    assert users_by_profile["benign:admin"] == {"root"}
    # Commands vary: many distinct cmdlines per profile.
    per_profile: dict[str, set[str]] = {}
    for item in items:
        if item.event.process is not None:
            per_profile.setdefault(item.scenario, set()).add(item.event.process.cmdline)
    for scenario, cmds in per_profile.items():
        assert len(cmds) >= 8, (scenario, len(cmds))


def test_slow_and_low_spaces_recon_beyond_c002_window() -> None:
    items = generate_labeled_events(
        seed=1, n_benign_sessions=0, n_attack_sessions=len(ATTACK_SCENARIOS)
    )
    a10 = [i.event for i in items if i.scenario == "A10_slow_and_low"]
    assert any(ev.type == "net_connect" for ev in a10)
    identity_exes = {"/usr/bin/whoami", "/usr/bin/id", "/usr/bin/uname", "/usr/bin/hostname"}
    stamp = [
        _epoch(ev.ts)
        for ev in a10
        if ev.type == "process_exec" and ev.process is not None and ev.process.exe in identity_exes
    ]
    assert len(stamp) == 4
    assert max(stamp) - min(stamp) > 60.0
    # The SUID hunt is still present (R014).
    assert any(
        ev.type == "process_exec"
        and ev.process is not None
        and ev.process.exe == "/usr/bin/find"
        and "-perm" in (ev.process.cmdline or "")
        for ev in a10
    )


def test_download_exec_scenario_uses_public_attack_ip_and_temp_payload() -> None:
    items = generate_labeled_events(seed=2, n_benign_sessions=0, n_attack_sessions=1)
    a04 = [i.event for i in items if i.scenario == "A04_download_exec_connect"]
    nets = [ev.net for ev in a04 if ev.type == "net_connect" and ev.net is not None]
    assert nets and all(net.dst_ip == "45.33.32.156" for net in nets)
    assert any(
        ev.type == "process_exec"
        and ev.process is not None
        and ev.process.exe == "/usr/bin/chmod"
        and "+x" in (ev.process.cmdline or "")
        for ev in a04
    )


def test_missing_catalogs_fall_back_without_breaking_scenarios(tmp_path) -> None:
    items = generate_labeled_events(
        seed=4,
        n_benign_sessions=3,
        n_attack_sessions=len(ATTACK_SCENARIOS),
        catalog_dir=tmp_path / "does-not-exist",
    )
    assert {i.scenario for i in items if i.label == "attack"} == set(ATTACK_SCENARIOS)
    assert {i.scenario for i in items if i.label == "benign"} == {
        f"benign:{p}" for p in BENIGN_PROFILES
    }


def test_write_jsonl(tmp_path) -> None:
    items = generate_labeled_events(seed=2, n_benign_sessions=1, n_attack_sessions=1)
    target = write_jsonl(items, tmp_path / "stream.jsonl")
    lines = target.read_text().splitlines()
    assert len(lines) == len(items)
    assert any('"label": "benign"' in line for line in lines)
    assert any('"label": "attack"' in line for line in lines)
