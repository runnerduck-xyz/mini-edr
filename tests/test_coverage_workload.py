"""Coverage experiment workload definition: markers, mix and record format."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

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
