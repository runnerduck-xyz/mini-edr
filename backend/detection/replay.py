"""Offline detection replay over stored events.

Usage:
    python -m backend.detection.replay --since 2026-12-14T00:00:00Z
    python -m backend.detection.replay --host victim-vm --until 2026-12-14T16:00:00Z
"""

from __future__ import annotations

import argparse
from pathlib import Path

from agent.config import load_config
from backend.detection.chains import ChainDetector
from backend.detection.pipeline import create_ml_detectors, run_detection
from backend.storage import db


def replay(
    *,
    host: str | None = None,
    since: str | None = None,
    until: str | None = None,
    db_path: str | Path | None = None,
) -> dict[str, int]:
    events = db.query_event_models(host=host, since=since, until=until, db_path=db_path)
    cfg = load_config()
    # A fresh chain matcher sees the whole window from scratch on replay.
    chain_detector = ChainDetector.from_dir(
        cfg["chains_dir"], cfg.get("tree_stop_set", ())
    )
    # Fresh ML detectors too, so sequence windows start from the replayed events.
    ml_detectors = create_ml_detectors(cfg)
    result = run_detection(
        events,
        db_path=db_path,
        config=cfg,
        chain_detector=chain_detector,
        ml_detectors=ml_detectors,
    )
    return {
        "events": int(result["events"]),
        "signals": int(result["signals"]),
        "incidents": int(result.get("incidents", 0)),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay stored events through detection")
    parser.add_argument("--host", default=None)
    parser.add_argument("--since", default=None, help="ISO-8601 UTC start (inclusive)")
    parser.add_argument("--until", default=None, help="ISO-8601 UTC end (inclusive)")
    parser.add_argument("--db", type=Path, default=None, help="SQLite path (default: config/env)")
    args = parser.parse_args(argv)
    result = replay(host=args.host, since=args.since, until=args.until, db_path=args.db)
    print(
        f"replayed {result['events']} events -> {result['signals']} new signals, "
        f"{result['incidents']} incidents"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
