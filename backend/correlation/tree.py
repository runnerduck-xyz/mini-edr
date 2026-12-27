"""Process-tree root and same-tree semantics used by chains, correlation and ML.

A "tree" is the set of processes sharing an ancestor below a configurable stop-set
(daemons/logins such as systemd, sshd, tmux). Everything above or equal to a stop-set
process is not part of the tree, so unrelated shells spawned by two different sshd
logins are never grouped together.
"""

from __future__ import annotations

import fnmatch
from pathlib import Path
from typing import Any

from backend.enrichment import processes as enrichment
from backend.enrichment.processes import EnrichedEvent

DEFAULT_STOP_SET = (
    "systemd",
    "init",
    "sshd",
    "login",
    "gdm*",
    "lightdm",
    "sddm",
    "tmux",
    "screen",
)


def basename(exe: str | None) -> str:
    return Path(exe).name if exe else ""


def is_stop_process(exe: str | None, stop_set: tuple[str, ...] | list[str]) -> bool:
    name = basename(exe)
    if not name:
        return False
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in stop_set)


def tree_root_from_chain(
    chain: list[dict[str, Any]],
    stop_set: tuple[str, ...] | list[str] = DEFAULT_STOP_SET,
) -> str | None:
    """Return process_key of the topmost process below the stop-set.

    `chain` is root-first and includes the process itself. If the process itself is a
    stop-set process (or no non-stop process exists) its own key is the root.
    """
    if not chain:
        return None
    collected: list[dict[str, Any]] = []
    for row in reversed(chain):
        if is_stop_process(row.get("exe"), stop_set):
            break
        collected.append(row)
    if not collected:
        return str(chain[-1]["process_key"])
    return str(collected[-1]["process_key"])


def tree_root_for_enriched(
    enriched: EnrichedEvent,
    stop_set: tuple[str, ...] | list[str] = DEFAULT_STOP_SET,
) -> str:
    from backend.detection.base import signal_process_key

    if enriched.process is None:
        return signal_process_key(enriched)
    chain = [*enriched.ancestors, enriched.process]
    return tree_root_from_chain(chain, stop_set) or str(enriched.process["process_key"])


def tree_root_for_process_key(
    process_key: str,
    stop_set: tuple[str, ...] | list[str] = DEFAULT_STOP_SET,
    db_path: str | Path | None = None,
) -> str:
    """Resolve tree root from the stored process table (used for stored signals)."""
    info = enrichment.lineage_for(process_key, db_path=db_path)
    if info is None or info.get("process") is None:
        return process_key
    chain = [*info.get("ancestors", []), info["process"]]
    return tree_root_from_chain(chain, stop_set) or process_key
