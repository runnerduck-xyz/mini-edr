"""Coverage experiment workload definition: markers, mix and record format."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from typing import Any

SCRIPT = Path(__file__).parent.parent / "scripts" / "coverage_experiment.py"


def load_module():
    spec = importlib.util.spec_from_file_location("coverage_experiment", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_workload_has_150_unique_marked_commands_split_by_duration() -> None:
    module = load_module()
    commands = module.build_workload()

    assert len(commands) == 150
    markers = [item["marker"] for item in commands]
    assert len(set(markers)) == 150
    for item in commands:
        text = " ".join(item["command"])
        assert re.search(rf"(?<!\d){re.escape(item['marker'])}(?!\d)", text)
    classes = {item["duration_class"] for item in commands}
    assert classes == {"short", "long"}
    assert sum(item["duration_class"] == "long" for item in commands) == 30
    assert sum(item["duration_class"] == "short" for item in commands) == 120


def test_chown_to_sudo_user_recursively_chowns_created_tree(
    tmp_path: Path,
) -> None:
    module = load_module()
    out = tmp_path / "m3_coverage"
    (out / "nested").mkdir(parents=True)
    (out / "workload.json").write_text("{}", encoding="utf-8")
    (out / "nested" / "events.jsonl").write_text("", encoding="utf-8")

    calls: list[tuple[Path, int, int]] = []

    def fake_chown(path: Any, uid: int, gid: int) -> None:
        calls.append((Path(path), uid, gid))

    env = {"SUDO_UID": "1000", "SUDO_GID": "1001"}
    count = module.chown_to_sudo_user(out, environ=env, chown_fn=fake_chown)
    assert count == 4
    assert {path for path, _, _ in calls} == {
        out,
        out / "workload.json",
        out / "nested",
        out / "nested" / "events.jsonl",
    }
    assert all((uid, gid) == (1000, 1001) for _, uid, gid in calls)

    assert module.chown_to_sudo_user(out, environ={}, chown_fn=fake_chown) == 0
    assert (
        module.chown_to_sudo_user(
            out, environ={"SUDO_UID": "x", "SUDO_GID": "1"}, chown_fn=fake_chown
        )
        == 0
    )


def test_cli_help_exits_without_running_experiment(
    capsys: Any, monkeypatch: Any
) -> None:
    module = load_module()

    def fail(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("experiment must not run for --help")

    monkeypatch.setattr(module, "run_experiment", fail)
    try:
        module.main(["--help"])
    except SystemExit as exc:
        assert exc.code == 0
    else:
        raise AssertionError("--help should exit")
    captured = capsys.readouterr().out
    assert "--out-dir" in captured
    assert "coverage experiment" in captured
