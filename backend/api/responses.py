"""Response log and approval endpoints (API-key protected)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from backend.api.ingest import require_api_key
from backend.correlation import engine as correlation_engine
from backend.policy import store as response_store

router = APIRouter(dependencies=[Depends(require_api_key)])


class ApprovePayload(BaseModel):
    approver: str | None = Field(default=None, max_length=200)


class ResultPayload(BaseModel):
    status: str | None = None
    result: dict[str, Any] = Field(default_factory=dict)
    detail: str | None = None


@router.get("/responses")
def list_responses(
    host: str | None = None,
    incident_id: str | None = None,
    status: str | None = None,
    action: str | None = None,
    limit: int = Query(default=200, ge=1, le=2000),
) -> dict[str, Any]:
    rows = response_store.list_responses(
        host=host,
        incident_id=incident_id,
        status=status,
        action=action,
        limit=limit,
    )
    return {"count": len(rows), "responses": rows}


@router.get("/responses/pending")
def pending(host: str | None = None) -> dict[str, Any]:
    rows = response_store.pending_responses(host=host)
    return {"count": len(rows), "responses": rows}


@router.get("/responses/{response_id}")
def get_response(response_id: str) -> dict[str, Any]:
    response = response_store.get_response(response_id)
    if response is None:
        raise HTTPException(status_code=404, detail="response not found")
    return response


@router.post("/responses/{response_id}/approve")
def approve(response_id: str, payload: ApprovePayload | None = None) -> dict[str, Any]:
    response, error = response_store.approve_response(
        response_id, approver=payload.approver if payload else None
    )
    if error == "response not found":
        raise HTTPException(status_code=404, detail=error)
    if error is not None:
        raise HTTPException(status_code=409, detail=error)
    assert response is not None
    return response


@router.post("/responses/{response_id}/result")
def result(response_id: str, payload: ResultPayload) -> dict[str, Any]:
    response, error = response_store.record_result(
        response_id,
        status=payload.status,
        result=payload.result,
        detail=payload.detail,
    )
    if error == "response not found":
        raise HTTPException(status_code=404, detail=error)
    if error is not None:
        raise HTTPException(status_code=400, detail=error)
    assert response is not None
    # Dry-run only simulates an action: record it, but do not pretend the incident
    # was contained. Only a real completed action transitions the state.
    if response["status"] == "completed" and response.get("incident_id"):
        correlation_engine.mark_contained(str(response["incident_id"]))
    return response
