"""Export stored events for a host/time range to parquet + metadata + registry.

Usage:
    python -m ml.export_dataset --host HOST --since 2026-01-01T00:00:00Z \
        --until 2026-01-02T00:00:00Z --id my-dataset

Writes data/datasets/<id>/events.parquet and metadata.json, and registers the
artifact (id, counts, time range, hosts, sha256) in data/registry.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from agent.config import load_config
from agent.schema import Event, event_process_key
from backend.storage import db

EVENT_COLUMNS = [
    "event_id",
    "schema_version",
    "host",
    "ts",
    "type",
    "source",
    "process_key",
    "pid",
    "ppid",
    "start_time",
    "start_time_approx",
    "exe",
    "cmdline",
    "user",
    "uid",
    "parent_exe",
    "parent_cmdline",
    "preexisting",
    "exe_sha256",
    "net_src_ip",
    "net_src_port",
    "dst_ip",
    "dst_port",
    "proto",
    "direction",
    "file_path",
    "file_op",
    "auth_user",
    "auth_method",
    "auth_success",
    "auth_src_ip",
    "raw_json",
]


def _normalize_ts(value: str | None) -> str | None:
    if value is None:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return (
        parsed.astimezone(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _row(event: Event) -> dict[str, Any]:
    row: dict[str, Any] = {column: None for column in EVENT_COLUMNS}
    row.update(
        {
            "event_id": event.event_id,
            "schema_version": event.schema_version,
            "host": event.host,
            "ts": event.ts,
            "type": event.type,
            "source": event.source,
            "process_key": event_process_key(event),
            "raw_json": event.model_dump_json(),
        }
    )
    if event.process is not None:
        p = event.process
        row.update(
            {
                "pid": p.pid,
                "ppid": p.ppid,
                "start_time": p.start_time,
                "start_time_approx": p.start_time_approx,
                "exe": p.exe,
                "cmdline": p.cmdline,
                "user": p.user,
                "uid": p.uid,
                "parent_exe": p.parent_exe,
                "parent_cmdline": p.parent_cmdline,
                "preexisting": p.preexisting,
                "exe_sha256": p.exe_sha256,
            }
        )
    elif event.net is not None:
        n = event.net
        row.update(
            {
                "pid": n.pid,
                "net_src_ip": n.src_ip,
                "net_src_port": n.src_port,
                "dst_ip": n.dst_ip,
                "dst_port": n.dst_port,
                "proto": n.proto,
                "direction": n.direction,
            }
        )
    elif event.file is not None:
        row.update({"pid": event.file.pid, "file_path": event.file.path, "file_op": event.file.op})
    elif event.auth is not None:
        row.update(
            {
                "auth_user": event.auth.user,
                "auth_method": event.auth.method,
                "auth_success": event.auth.success,
                "auth_src_ip": event.auth.src_ip,
            }
        )
    return row


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_registry(path: str | Path) -> dict[str, list[dict[str, Any]]]:
    registry_path = Path(path)
    if not registry_path.exists():
        return {"datasets": [], "models": []}
    data = json.loads(registry_path.read_text(encoding="utf-8"))
    data.setdefault("datasets", [])
    data.setdefault("models", [])
    return data


def save_registry(registry: dict[str, list[dict[str, Any]]], path: str | Path) -> None:
    registry_path = Path(path)
    registry_path.parent.mkdir(parents=True, exist_ok=True)
    registry_path.write_text(json.dumps(registry, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def register_artifact(entry: dict[str, Any], path: str | Path) -> None:
    registry = load_registry(path)
    kind = entry["kind"]
    bucket = "datasets" if kind == "dataset" else "models"
    items = [item for item in registry.get(bucket, []) if item.get("id") != entry["id"]]
    items.append(entry)
    registry[bucket] = items
    save_registry(registry, path)


def export_dataset(
    *,
    dataset_id: str,
    host: str | None = None,
    since: str | None = None,
    until: str | None = None,
    db_path: str | Path | None = None,
    datasets_dir: str | Path | None = None,
    registry_path: str | Path | None = None,
    description: str | None = None,
) -> dict[str, Any]:
    """Query events, write parquet + metadata, register the dataset, return metadata."""
    if not dataset_id or "/" in dataset_id or dataset_id.startswith("."):
        raise ValueError("dataset id must be a simple name (no slashes)")
    config = load_config()
    out_root = Path(datasets_dir if datasets_dir is not None else config["datasets_dir"])
    registry_file = Path(registry_path if registry_path is not None else config["registry_path"])
    since_norm = _normalize_ts(since)
    until_norm = _normalize_ts(until)

    events = db.query_event_models(
        host=host, since=since_norm, until=until_norm, db_path=db_path
    )
    rows = [_row(event) for event in events]
    frame = pd.DataFrame(rows, columns=EVENT_COLUMNS)
    target_dir = out_root / dataset_id
    target_dir.mkdir(parents=True, exist_ok=True)
    parquet_path = target_dir / "events.parquet"
    frame.to_parquet(parquet_path, index=False)

    by_type: dict[str, int] = {}
    by_host: dict[str, int] = {}
    for event in events:
        by_type[event.type] = by_type.get(event.type, 0) + 1
        by_host[event.host] = by_host.get(event.host, 0) + 1
    first_ts = min((e.ts for e in events), default=None)
    last_ts = max((e.ts for e in events), default=None)
    duration = 0.0
    if first_ts and last_ts:
        duration = max(
            0.0,
            datetime.fromisoformat(last_ts.replace("Z", "+00:00")).timestamp()
            - datetime.fromisoformat(first_ts.replace("Z", "+00:00")).timestamp(),
        )

    parquet_sha = _sha256_file(parquet_path)
    created = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    metadata: dict[str, Any] = {
        "id": dataset_id,
        "kind": "dataset",
        "description": description or f"Exported events dataset {dataset_id}",
        "created_ts": created,
        "filters": {"host": host, "since": since_norm, "until": until_norm},
        "counts": {"total": len(events), "by_type": by_type, "by_host": by_host},
        "time_range": {"first_ts": first_ts, "last_ts": last_ts},
        "duration_seconds": round(duration, 3),
        "hosts": sorted(by_host),
        "columns": EVENT_COLUMNS,
        "files": {
            "events.parquet": {
                "sha256": parquet_sha,
                "bytes": parquet_path.stat().st_size,
                "rows": len(events),
            }
        },
        "sha256": parquet_sha,
    }
    metadata_path = target_dir / "metadata.json"
    metadata_path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    entry = {
        "id": dataset_id,
        "kind": "dataset",
        "description": metadata["description"],
        "host_env": host or ",".join(metadata["hosts"]) or "all",
        "collected_on": (first_ts[:10] if first_ts else created[:10]),
        "duration": f"{duration:.1f}s",
        "events": len(events),
        "path": str(target_dir),
        "sha256": parquet_sha,
        "created_ts": created,
        "counts": metadata["counts"],
        "time_range": metadata["time_range"],
        "hosts": metadata["hosts"],
    }
    register_artifact(entry, registry_file)
    metadata["registry_path"] = str(registry_file)
    metadata["path"] = str(target_dir)
    return metadata


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export stored events to a parquet dataset")
    parser.add_argument("--host", default=None)
    parser.add_argument("--since", default=None)
    parser.add_argument("--until", default=None)
    parser.add_argument("--id", required=True, dest="dataset_id")
    parser.add_argument("--db", type=Path, default=None)
    parser.add_argument("--description", default=None)
    args = parser.parse_args(argv)
    metadata = export_dataset(
        dataset_id=args.dataset_id,
        host=args.host,
        since=args.since,
        until=args.until,
        db_path=args.db,
        description=args.description,
    )
    print(
        f"dataset {args.dataset_id}: {metadata['counts']['total']} events -> "
        f"{Path(metadata['path']) / 'events.parquet'} sha256={metadata['sha256']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
