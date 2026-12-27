"""Regenerate Data/Model registry tables in HISTORY.md from data/registry.json.

Usage:
    python scripts/update_history_registry.py
    python scripts/update_history_registry.py --registry data/registry.json --history HISTORY.md

The generated tables replace everything between <!-- REGISTRY:START --> and
<!-- REGISTRY:END --> in HISTORY.md. Older entries remain available in registry.json
(and existing rows outside the markers are not touched).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

START_MARKER = "<!-- REGISTRY:START -->"
END_MARKER = "<!-- REGISTRY:END -->"


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def render_registry_tables(registry: dict[str, Any]) -> str:
    """Markdown for both registry tables (without the markers themselves)."""
    lines: list[str] = [
        "## Data registry",
        "| ID | Description | Host / env | Collected on | Duration | Events | Path | sha256 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for item in registry.get("datasets", []):
        lines.append(
            "| "
            + " | ".join(
                _cell(item.get(key))
                for key in (
                    "id",
                    "description",
                    "host_env",
                    "collected_on",
                    "duration",
                    "events",
                    "path",
                    "sha256",
                )
            )
            + " |"
        )
    lines += [
        "",
        "## Model registry",
        "| ID | Algorithm | Features | Trained on (data ID) | Metrics | Path | sha256 | Date |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for item in registry.get("models", []):
        metrics = item.get("metrics")
        if isinstance(metrics, (dict, list)):
            metrics = json.dumps(metrics, sort_keys=True)
        lines.append(
            "| "
            + " | ".join(
                _cell(value)
                for value in (
                    item.get("id"),
                    item.get("algorithm"),
                    item.get("features"),
                    item.get("trained_on"),
                    metrics,
                    item.get("path"),
                    item.get("sha256"),
                    item.get("date"),
                )
            )
            + " |"
        )
    return "\n".join(lines)


def update_history_registry(history_path: Path, registry_path: Path) -> str:
    text = history_path.read_text(encoding="utf-8")
    if START_MARKER not in text or END_MARKER not in text:
        raise ValueError(
            f"{history_path} must contain {START_MARKER} and {END_MARKER} markers"
        )
    registry = (
        json.loads(registry_path.read_text(encoding="utf-8"))
        if registry_path.exists()
        else {"datasets": [], "models": []}
    )
    rendered = render_registry_tables(registry)
    before, rest = text.split(START_MARKER, 1)
    _, after = rest.split(END_MARKER, 1)
    new_text = f"{before}{START_MARKER}\n{rendered}\n{END_MARKER}{after}"
    history_path.write_text(new_text, encoding="utf-8")
    return rendered


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Update HISTORY registry tables")
    parser.add_argument("--registry", type=Path, default=REPO_ROOT / "data" / "registry.json")
    parser.add_argument("--history", type=Path, default=REPO_ROOT / "HISTORY.md")
    args = parser.parse_args(argv)
    update_history_registry(args.history, args.registry)
    print(f"updated {args.history} from {args.registry}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
