"""HTTP API of the mini-edr backend.

create_app() is a factory so tests can check the startup rules and build isolated apps.
The module-level `app` is what uvicorn imports (`backend.api.main:app`).
"""

from __future__ import annotations

import os

from fastapi import FastAPI

from backend.api.commands import router as commands_router
from backend.api.heartbeat import router as heartbeat_router
from backend.api.incidents import router as incidents_router
from backend.api.ingest import router as ingest_router
from backend.api.processes import router as processes_router
from backend.api.responses import router as responses_router
from backend.api.signals import router as signals_router
from backend.storage import db


def create_app() -> FastAPI:
    # Refuse to start without the shared key: an unauthenticated ingest endpoint on a
    # network address would let anyone inject fake telemetry.
    if not os.environ.get("EDR_API_KEY"):
        raise RuntimeError(
            "EDR_API_KEY is not set; refusing to start the backend. "
            "Export it (e.g. in .env or your shell) before running uvicorn."
        )

    app = FastAPI(title="mini-edr backend", version="0.2.0")
    db.init_db()  # idempotent: creates table, indexes and WAL on first start

    # Public liveness probe: no key, no database access.
    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(ingest_router)
    app.include_router(processes_router)
    app.include_router(signals_router)
    app.include_router(incidents_router)
    app.include_router(responses_router)
    app.include_router(commands_router)
    app.include_router(heartbeat_router)
    return app


app = create_app()
