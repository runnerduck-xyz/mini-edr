"""Agent heartbeat client: POSTs health/statistics to the backend every ~30s."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

import httpx

from agent.config import load_config

DEFAULT_HEARTBEAT_INTERVAL = 30.0


def spool_size_bytes(spool_dir: str | Path) -> int:
    """Total bytes of queued spool files (0 when the spool is empty/absent)."""
    directory = Path(spool_dir)
    if not directory.is_dir():
        return 0
    total = 0
    for path in directory.glob("*.jsonl"):
        try:
            total += path.stat().st_size
        except OSError:
            continue
    return total


def sensor_stats_for(sensors: Iterable[Any]) -> dict[str, Any]:
    """Collect stats() from sensors that expose it, keyed by class name."""
    stats: dict[str, Any] = {}
    for sensor in sensors:
        method = getattr(sensor, "stats", None)
        if callable(method):
            try:
                stats[type(sensor).__name__] = method()
            except Exception as exc:  # stats must never break heartbeat collection
                stats[type(sensor).__name__] = {"error": str(exc)}
    return stats


class HeartbeatSender:
    """Small httpx client for POST /heartbeat (API key from EDR_API_KEY or argument)."""

    def __init__(
        self,
        backend_url: str,
        host: str,
        *,
        api_key: str | None = None,
        timeout: float = 5.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not backend_url:
            raise ValueError("backend_url must not be empty")
        key = api_key if api_key is not None else os.environ.get("EDR_API_KEY")
        if not key:
            raise ValueError("EDR_API_KEY is not set and no api_key was given")
        self.backend_url = backend_url.rstrip("/")
        self.host = host
        self.api_key = key
        self._client = httpx.Client(
            base_url=self.backend_url, timeout=timeout, transport=transport
        )

    def send(
        self,
        *,
        event_rate: float = 0.0,
        spool_size: int = 0,
        sensor_stats: dict[str, Any] | None = None,
        agent_ts: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "host": self.host,
            "event_rate": max(0.0, float(event_rate)),
            "spool_size": max(0, int(spool_size)),
            "sensor_stats": sensor_stats or {},
            "agent_ts": agent_ts,
        }
        response = self._client.post(
            "/heartbeat", json=payload, headers={"X-API-Key": self.api_key}
        )
        response.raise_for_status()
        return response.json()

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "HeartbeatSender":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


def main(argv: Sequence[str] | None = None) -> int:
    """Standalone heartbeat CLI (the responder also sends heartbeats by default)."""
    parser = argparse.ArgumentParser(description="mini-edr agent heartbeat")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--host", default=None, help="override config host")
    parser.add_argument("--backend-url", default=None, help="override config backend_url")
    parser.add_argument("--spool-dir", default=None, help="override config spool_dir")
    parser.add_argument("--once", action="store_true", help="send one heartbeat and exit")
    parser.add_argument("--interval", type=float, default=None, help="seconds between beats")
    parser.add_argument("--duration", type=float, default=None, help="stop after this many seconds")
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    host = args.host or str(config["host"])
    backend_url = args.backend_url or str(config["backend_url"])
    spool_dir = args.spool_dir or str(config["spool_dir"])
    interval = float(args.interval if args.interval is not None else config["heartbeat_interval"])
    if interval <= 0:
        parser.error("interval must be greater than 0")
    if not args.once and args.duration is not None and args.duration <= 0:
        parser.error("duration must be greater than 0")

    try:
        sender = HeartbeatSender(backend_url, host)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    deadline = None
    if args.once:
        deadline = time.monotonic()
    elif args.duration is not None:
        deadline = time.monotonic() + args.duration
    try:
        while True:
            try:
                result = sender.send(spool_size=spool_size_bytes(spool_dir))
                print(json.dumps(result, sort_keys=True), flush=True)
            except httpx.HTTPError as exc:
                print(f"heartbeat failed: {exc}", file=sys.stderr)
                if args.once:
                    return 2
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return 0
                time.sleep(min(interval, remaining))
            else:
                time.sleep(interval)
    except KeyboardInterrupt:
        return 130
    finally:
        sender.close()


if __name__ == "__main__":
    raise SystemExit(main())
