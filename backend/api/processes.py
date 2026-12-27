"""Process inventory, lineage and tree endpoints (read-only, API-key protected)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.api.ingest import require_api_key
from backend.enrichment import processes as enrichment

router = APIRouter(dependencies=[Depends(require_api_key)])


@router.get("/processes")
def list_processes(host: str | None = None, limit: int = Query(default=1000, ge=1, le=5000)) -> dict[str, Any]:
    rows = enrichment.list_processes(host=host, limit=limit)
    return {"count": len(rows), "processes": rows}


@router.get("/processes/{process_key}")
def get_process(process_key: str) -> dict[str, Any]:
    row = enrichment.get_process(process_key)
    if row is None:
        raise HTTPException(status_code=404, detail="process not found")
    return row


@router.get("/processes/{process_key}/lineage")
def get_lineage(process_key: str) -> dict[str, Any]:
    row = enrichment.lineage_for(process_key)
    if row is None:
        raise HTTPException(status_code=404, detail="process not found")
    return row


@router.get("/processes/{process_key}/tree")
def get_tree(process_key: str) -> dict[str, Any]:
    row = enrichment.tree_for(process_key)
    if row is None:
        raise HTTPException(status_code=404, detail="process not found")
    return row
