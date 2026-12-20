"""FastAPI application for CloudSage AI."""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from . import services

services.load_backend_env()

_DEFAULT_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"
_cors_origins = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", _DEFAULT_ORIGINS).split(",")
    if origin.strip()
]

app = FastAPI(
    title="CloudSage AI API",
    description="Python FastAPI backend serving AWS snapshots, diagnostics, and history.",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class RunDiagnosticsRequest(BaseModel):
    use_sample_data: bool | None = None
    store_snapshot_json: bool = True


@app.get("/api/health")
def health() -> dict[str, Any]:
    return services.check_backend_health()


@app.get("/api/diagnostics/runs")
def list_runs(
    limit: int = Query(default=20, ge=1, le=200),
    account_id: str | None = None,
    region: str | None = None,
) -> dict[str, Any]:
    runs = services.fetch_runs(limit=limit, account_id=account_id, region=region)
    return {"runs": runs, "count": len(runs)}


@app.get("/api/diagnostics/runs/latest")
def latest_run() -> dict[str, Any]:
    run = services.fetch_latest_run()
    if run is None:
        raise HTTPException(status_code=404, detail="No diagnostic runs found.")
    return run


@app.get("/api/diagnostics/runs/{run_id}")
def get_run(run_id: int) -> dict[str, Any]:
    run = services.fetch_run_detail(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail=f"Diagnostic run {run_id} not found.")
    return run


@app.get("/api/diagnostics/findings")
def list_findings(
    status: str | None = None,
    run_id: int | None = None,
    resource_id: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    findings = services.fetch_findings(
        status=status,
        run_id=run_id,
        resource_id=resource_id,
        limit=limit,
    )
    return {"findings": findings, "count": len(findings)}


@app.post("/api/diagnostics/run", status_code=201)
def run_diagnostics(payload: RunDiagnosticsRequest | None = None) -> dict[str, Any]:
    req = payload or RunDiagnosticsRequest()
    return services.trigger_diagnostic_run(
        use_sample_data=req.use_sample_data,
        store_snapshot_json=req.store_snapshot_json,
    )


@app.get("/api/resources")
def get_resources(service: str | None = None) -> dict[str, Any]:
    return services.fetch_latest_resources(service=service)


@app.get("/api/alerts")
def get_alerts() -> dict[str, Any]:
    return services.fetch_latest_alerts()


@app.get("/api/incidents")
def get_incidents(
    run_id: int | None = None,
    include_unknown: bool = True,
) -> dict[str, Any]:
    return services.fetch_incidents(run_id=run_id, include_unknown=include_unknown)
