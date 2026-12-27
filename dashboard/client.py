"""Read/write API client for the Streamlit dashboard.

The dashboard never touches SQLite or the filesystem: every number and table comes
from backend HTTP endpoints, authenticated with the EDR_API_KEY environment variable.
"""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import quote

import httpx

DEFAULT_BACKEND_URL = "http://127.0.0.1:8000"


class APIClient:
    """Small typed wrapper around the mini-edr backend API."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not base_url:
            raise ValueError("backend URL must not be empty")
        if not api_key:
            raise ValueError("api_key must not be empty")
        self.base_url = base_url.rstrip("/")
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=timeout,
            headers={"X-API-Key": api_key},
            transport=transport,
        )

    @classmethod
    def from_env(cls, **kwargs: Any) -> "APIClient":
        """Build a client from EDR_API_KEY and optional EDR_BACKEND_URL."""
        key = os.environ.get("EDR_API_KEY")
        if not key:
            raise ValueError("EDR_API_KEY is not set; export it before starting the dashboard")
        base_url = os.environ.get("EDR_BACKEND_URL", DEFAULT_BACKEND_URL)
        return cls(base_url, key, **kwargs)

    # ---- lifecycle -----------------------------------------------------------------

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "APIClient":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # ---- request helpers -----------------------------------------------------------

    def _get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        response = self._client.get(path, params=params)
        response.raise_for_status()
        return response.json()

    def _post(self, path: str, payload: dict[str, Any] | None = None) -> Any:
        response = self._client.post(path, json=payload)
        response.raise_for_status()
        return response.json()

    @staticmethod
    def _clean(params: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in params.items() if value is not None}

    @staticmethod
    def _quote(value: str) -> str:
        return quote(value, safe="")

    # ---- endpoints -----------------------------------------------------------------

    def health(self) -> dict[str, Any]:
        return self._get("/health")

    def stats(self) -> dict[str, Any]:
        return self._get("/stats")

    def events(self, **params: Any) -> list[dict[str, Any]]:
        payload = self._get("/events", params=self._clean(params))
        return list(payload.get("events", []))

    def signals(self, **params: Any) -> list[dict[str, Any]]:
        payload = self._get("/signals", params=self._clean(params))
        return list(payload.get("signals", []))

    def incidents(self, **params: Any) -> list[dict[str, Any]]:
        payload = self._get("/incidents", params=self._clean(params))
        return list(payload.get("incidents", []))

    def incident(self, incident_id: str) -> dict[str, Any]:
        payload = self._get(f"/incidents/{self._quote(incident_id)}")
        return dict(payload)

    def processes(self, **params: Any) -> list[dict[str, Any]]:
        payload = self._get("/processes", params=self._clean(params))
        return list(payload.get("processes", []))

    def process(self, process_key: str) -> dict[str, Any]:
        payload = self._get(f"/processes/{self._quote(process_key)}")
        return dict(payload)

    def lineage(self, process_key: str) -> dict[str, Any]:
        payload = self._get(f"/processes/{self._quote(process_key)}/lineage")
        return dict(payload)

    def tree(self, process_key: str) -> dict[str, Any]:
        payload = self._get(f"/processes/{self._quote(process_key)}/tree")
        return dict(payload)

    def responses(self, **params: Any) -> list[dict[str, Any]]:
        payload = self._get("/responses", params=self._clean(params))
        return list(payload.get("responses", []))

    def pending_responses(self, host: str | None = None) -> list[dict[str, Any]]:
        payload = self._get("/responses/pending", params=self._clean({"host": host}))
        return list(payload.get("responses", []))

    def approve_response(self, response_id: str, approver: str = "dashboard") -> dict[str, Any]:
        payload = self._post(
            f"/responses/{self._quote(response_id)}/approve", {"approver": approver}
        )
        return dict(payload)

    def heartbeats(self, host: str | None = None) -> list[dict[str, Any]]:
        payload = self._get("/heartbeats", params=self._clean({"host": host}))
        return list(payload.get("heartbeats", []))
