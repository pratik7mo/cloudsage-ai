"""Service layer bridging FastAPI with collectors, analyzer, and PostgreSQL."""

from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parents[1]
DIAGNOSTICS_DIR = REPO_ROOT / "diagnostics" / "python"
DIAGNOSTICS_SRC = DIAGNOSTICS_DIR / "src"
COLLECTOR_ROOT = REPO_ROOT / "collectors" / "aws-python"

if str(DIAGNOSTICS_SRC) not in sys.path:
    sys.path.insert(0, str(DIAGNOSTICS_SRC))

import analyzer  # noqa: E402
from db.connection import check_connection  # noqa: E402
from db.repository import (  # noqa: E402
    get_diagnostic_run,
    get_latest_snapshot,
    list_diagnostic_runs,
    list_findings_by_status,
    list_findings_for_resource,
    save_diagnostic_run,
)


def load_backend_env() -> None:
    """Load backend/.env or diagnostics/python/.env if DATABASE_URL is unset."""
    try:
        from dotenv import load_dotenv
    except ImportError:
        return

    for candidate in (BACKEND_DIR / ".env", DIAGNOSTICS_DIR / ".env"):
        if candidate.exists():
            load_dotenv(candidate, override=False)


def _collect_snapshot(*, use_sample_data: bool = True) -> dict[str, Any]:
    """Import collectors/aws-python/src/main.py cleanly without `src` collision."""
    if str(COLLECTOR_ROOT) not in sys.path:
        sys.path.insert(0, str(COLLECTOR_ROOT))
    collector_main = importlib.import_module("src.main")
    return collector_main.collect_snapshot(use_sample_data=use_sample_data)


def check_backend_health() -> dict[str, Any]:
    """Return API and PostgreSQL health status."""
    load_backend_env()
    try:
        db_status = check_connection()
    except Exception as exc:  # noqa: BLE001 — surfaced cleanly in health payload
        return {
            "service": "cloudsage-fastapi",
            "status": "DEGRADED",
            "database": {"ok": False, "error": str(exc)},
        }

    return {
        "service": "cloudsage-fastapi",
        "status": "UP" if db_status.get("ok") else "DEGRADED",
        "database": db_status,
    }


def fetch_runs(
    *,
    limit: int = 20,
    account_id: str | None = None,
    region: str | None = None,
) -> list[dict[str, Any]]:
    load_backend_env()
    return list_diagnostic_runs(limit=limit, account_id=account_id, region=region)


def fetch_run_detail(run_id: int) -> dict[str, Any] | None:
    load_backend_env()
    return get_diagnostic_run(run_id)


def fetch_latest_run() -> dict[str, Any] | None:
    load_backend_env()
    runs = list_diagnostic_runs(limit=1)
    if not runs:
        return None
    return get_diagnostic_run(int(runs[0]["id"]))


def fetch_findings(
    *,
    status: str | None = None,
    run_id: int | None = None,
    resource_id: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    load_backend_env()
    if resource_id:
        findings = list_findings_for_resource(resource_id, limit=limit)
        if status:
            expected = status.strip().upper()
            findings = [f for f in findings if f.get("status") == expected]
        if run_id is not None:
            findings = [f for f in findings if f.get("run_id") == run_id]
        return findings

    if status:
        return list_findings_by_status(status, run_id=run_id, limit=limit)

    if run_id is not None:
        run = get_diagnostic_run(run_id)
        return list(run.get("findings") or []) if run else []

    latest = fetch_latest_run()
    return list(latest.get("findings") or []) if latest else []


def trigger_diagnostic_run(
    *,
    use_sample_data: bool | None = None,
    store_snapshot_json: bool = True,
) -> dict[str, Any]:
    """Run collector -> analyzer -> PostgreSQL save and return the persisted run."""
    load_backend_env()
    if use_sample_data is None:
        use_sample_data = os.getenv("USE_SAMPLE_DATA", "true").lower() == "true"

    snapshot = _collect_snapshot(use_sample_data=use_sample_data)
    result = analyzer.analyze_snapshot(snapshot)
    run_id = save_diagnostic_run(
        result,
        snapshot=snapshot,
        store_snapshot_json=store_snapshot_json,
    )
    persisted = get_diagnostic_run(run_id)
    if persisted is not None:
        return persisted
    return {"id": run_id, **result}


def fetch_latest_resources(service: str | None = None) -> dict[str, Any]:
    """Return AWS resources from the latest persisted snapshot_json."""
    load_backend_env()
    record = get_latest_snapshot()
    if record is None:
        return {
            "has_snapshot": False,
            "run_id": None,
            "account_id": None,
            "region": None,
            "source_mode": None,
            "resources": {},
        }

    snapshot = record.get("snapshot") or {}
    resources = snapshot.get("resources") or {}
    if service:
        key = service.strip().lower()
        resources = {k: v for k, v in resources.items() if k.lower() == key}

    return {
        "has_snapshot": True,
        "run_id": record.get("run_id"),
        "account_id": record.get("account_id"),
        "region": record.get("region"),
        "source_mode": record.get("source_mode"),
        "collected_at": record.get("snapshot_collected_at"),
        "resources": resources,
    }


def fetch_latest_alerts() -> dict[str, Any]:
    """Return CloudWatch alerts from the latest persisted snapshot_json."""
    load_backend_env()
    record = get_latest_snapshot()
    if record is None:
        return {"has_snapshot": False, "run_id": None, "alerts": []}

    snapshot = record.get("snapshot") or {}
    return {
        "has_snapshot": True,
        "run_id": record.get("run_id"),
        "account_id": record.get("account_id"),
        "region": record.get("region"),
        "alerts": list(snapshot.get("alerts") or []),
    }


def fetch_incidents(
    *, run_id: int | None = None, include_unknown: bool = True
) -> dict[str, Any]:
    """Return FAIL (and optionally UNKNOWN) findings as actionable incidents."""
    load_backend_env()
    target_run = (
        get_diagnostic_run(run_id) if run_id is not None else fetch_latest_run()
    )
    if target_run is None:
        return {"run_id": run_id, "incidents": [], "total": 0}

    allowed = {"FAIL", "UNKNOWN"} if include_unknown else {"FAIL"}
    incidents = [
        finding
        for finding in (target_run.get("findings") or [])
        if finding.get("status") in allowed
    ]
    incidents.sort(key=lambda f: 0 if f.get("status") == "FAIL" else 1)

    return {
        "run_id": target_run.get("id"),
        "account_id": target_run.get("account_id"),
        "region": target_run.get("region"),
        "created_at": target_run.get("created_at"),
        "total": len(incidents),
        "incidents": incidents,
    }
