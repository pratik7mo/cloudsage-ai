"""PostgreSQL persistence & retrieval for Phase 2 diagnostic runs.

All writes for a single analyze_snapshot() run execute inside one database
transaction across:
  - diagnostic_runs
  - diagnostic_findings
  - finding_affected_resources
  - finding_evidence
  - finding_missing_information

analyzer.py stays completely DB-free; this module sits on top of it.
"""

from __future__ import annotations

import json
from typing import Any

from .config import DatabaseConfig
from .connection import connection_cursor

_VALID_FINDING_STATUSES = {"PASS", "FAIL", "UNKNOWN"}


def _safe_non_negative_int(value: Any, default: int = 0) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return parsed if parsed >= 0 else default


def _normalize_finding_status(status: Any) -> str:
    text = str(status or "UNKNOWN").strip().upper()
    return text if text in _VALID_FINDING_STATUSES else "UNKNOWN"


def _normalize_confidence(value: Any) -> float | None:
    if value is None:
        return None
    try:
        parsed = round(float(value), 2)
    except (TypeError, ValueError):
        return None
    if 0.0 <= parsed <= 1.0:
        return parsed
    return None


def _split_affected_resource(item: Any) -> tuple[str, str, dict[str, Any]]:
    """Extract (resource_type, resource_id, extra_attributes) from a finding resource."""
    if not isinstance(item, dict):
        return "unknown", str(item or "unknown")[:255], {}

    resource_type = str(
        item.get("resource_type") or item.get("type") or "unknown"
    )[:64]
    resource_id = str(
        item.get("resource_id") or item.get("id") or item.get("name") or "unknown"
    )[:255]
    attributes = {
        k: v
        for k, v in item.items()
        if k not in {"resource_type", "resource_id", "type", "id"}
    }
    return resource_type, resource_id, attributes


def save_diagnostic_run(
    result: dict[str, Any],
    *,
    snapshot: dict[str, Any] | None = None,
    engine: str = "deterministic-python",
    store_snapshot_json: bool = True,
    store_result_json: bool = True,
    config: DatabaseConfig | None = None,
) -> int:
    """Persist one analyze_snapshot() result and all findings in a single transaction.

    Returns the newly created diagnostic_runs.id.
    """
    if not isinstance(result, dict):
        raise ValueError("result must be a dictionary produced by analyze_snapshot().")

    findings = list(result.get("findings") or [])
    summary = result.get("summary") or {}
    safe_snapshot = snapshot if isinstance(snapshot, dict) else {}

    account_id = str(
        result.get("account_id") or safe_snapshot.get("account_id") or ""
    )[:32]
    region = str(result.get("region") or safe_snapshot.get("region") or "")[:32]
    source_mode = str(
        result.get("source_mode") or safe_snapshot.get("source_mode") or "unknown"
    )[:32]
    schema_version = (
        str(safe_snapshot.get("schema_version"))[:32]
        if safe_snapshot.get("schema_version") is not None
        else None
    )
    snapshot_collected_at = safe_snapshot.get("collected_at")

    total_findings = _safe_non_negative_int(
        summary.get("total_findings"), default=len(findings)
    )
    confirmed = _safe_non_negative_int(
        summary.get("confirmed"),
        default=sum(
            1
            for f in findings
            if isinstance(f, dict) and _normalize_finding_status(f.get("status")) == "FAIL"
        ),
    )
    suspected = _safe_non_negative_int(
        summary.get("suspected"),
        default=sum(
            1
            for f in findings
            if isinstance(f, dict)
            and _normalize_finding_status(f.get("status")) == "UNKNOWN"
        ),
    )

    snapshot_payload = (
        json.dumps(safe_snapshot) if store_snapshot_json and safe_snapshot else None
    )
    result_payload = json.dumps(result) if store_result_json else None

    with connection_cursor(config) as (conn, cur):
        try:
            cur.execute(
                """
                INSERT INTO diagnostic_runs (
                    account_id,
                    region,
                    source_mode,
                    engine,
                    schema_version,
                    total_findings,
                    confirmed,
                    suspected,
                    snapshot_collected_at,
                    snapshot_json,
                    result_json
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb)
                RETURNING id
                """,
                (
                    account_id,
                    region,
                    source_mode,
                    engine[:64],
                    schema_version,
                    total_findings,
                    confirmed,
                    suspected,
                    snapshot_collected_at,
                    snapshot_payload,
                    result_payload,
                ),
            )
            run_id = int(cur.fetchone()[0])

            for seq_no, finding in enumerate(findings):
                if not isinstance(finding, dict):
                    continue
                cur.execute(
                    """
                    INSERT INTO diagnostic_findings (
                        run_id,
                        scenario_id,
                        title,
                        status,
                        severity,
                        confidence,
                        root_cause,
                        recommended_action,
                        sequence_no
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        run_id,
                        str(finding.get("scenario_id") or "UNKNOWN_SCENARIO")[:128],
                        str(finding.get("title") or "Diagnostic check")[:255],
                        _normalize_finding_status(finding.get("status")),
                        str(finding.get("severity") or "LOW")[:16],
                        _normalize_confidence(finding.get("confidence")),
                        str(finding.get("root_cause") or ""),
                        str(
                            finding.get("recommended_fix")
                            or finding.get("recommended_action")
                            or ""
                        ),
                        seq_no,
                    ),
                )
                finding_id = int(cur.fetchone()[0])

                for res_seq, resource in enumerate(
                    finding.get("affected_resources") or []
                ):
                    res_type, res_id, attrs = _split_affected_resource(resource)
                    cur.execute(
                        """
                        INSERT INTO finding_affected_resources (
                            finding_id,
                            resource_type,
                            resource_id,
                            sequence_no,
                            attributes
                        )
                        VALUES (%s, %s, %s, %s, %s::jsonb)
                        """,
                        (
                            finding_id,
                            res_type,
                            res_id,
                            res_seq,
                            json.dumps(attrs),
                        ),
                    )

                for ev_seq, evidence_text in enumerate(finding.get("evidence") or []):
                    cur.execute(
                        """
                        INSERT INTO finding_evidence (
                            finding_id,
                            sequence_no,
                            evidence_text
                        )
                        VALUES (%s, %s, %s)
                        """,
                        (finding_id, ev_seq, str(evidence_text)),
                    )

                for miss_seq, missing_text in enumerate(
                    finding.get("missing_information") or []
                ):
                    cur.execute(
                        """
                        INSERT INTO finding_missing_information (
                            finding_id,
                            sequence_no,
                            missing_text
                        )
                        VALUES (%s, %s, %s)
                        """,
                        (finding_id, miss_seq, str(missing_text)),
                    )

            conn.commit()
        except Exception:
            conn.rollback()
            raise

    return run_id


def _iso_or_none(value: Any) -> str | None:
    if value is None:
        return None
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def list_diagnostic_runs(
    *,
    limit: int = 20,
    account_id: str | None = None,
    region: str | None = None,
    config: DatabaseConfig | None = None,
) -> list[dict[str, Any]]:
    """Return recent diagnostic runs ordered newest-first."""
    safe_limit = max(1, min(int(limit), 200))
    clauses: list[str] = []
    params: list[Any] = []
    if account_id:
        clauses.append("account_id = %s")
        params.append(account_id)
    if region:
        clauses.append("region = %s")
        params.append(region)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(safe_limit)

    with connection_cursor(config) as (conn, cur):
        cur.execute(
            f"""
            SELECT
                id,
                account_id,
                region,
                source_mode,
                engine,
                schema_version,
                total_findings,
                confirmed,
                suspected,
                snapshot_collected_at,
                created_at
            FROM diagnostic_runs
            {where_sql}
            ORDER BY created_at DESC, id DESC
            LIMIT %s
            """,
            tuple(params),
        )
        rows = cur.fetchall()
        conn.commit()

    return [
        {
            "id": row[0],
            "account_id": row[1],
            "region": row[2],
            "source_mode": row[3],
            "engine": row[4],
            "schema_version": row[5],
            "total_findings": row[6],
            "confirmed": row[7],
            "suspected": row[8],
            "snapshot_collected_at": _iso_or_none(row[9]),
            "created_at": _iso_or_none(row[10]),
        }
        for row in rows
    ]


def _hydrate_findings(
    cur: Any, finding_rows: list[tuple[Any, ...]]
) -> list[dict[str, Any]]:
    """Attach child resources, evidence, and missing_information rows in order."""
    if not finding_rows:
        return []

    finding_ids = [row[0] for row in finding_rows]
    resources_by_finding: dict[int, list[dict[str, Any]]] = {fid: [] for fid in finding_ids}
    evidence_by_finding: dict[int, list[str]] = {fid: [] for fid in finding_ids}
    missing_by_finding: dict[int, list[str]] = {fid: [] for fid in finding_ids}

    cur.execute(
        """
        SELECT finding_id, resource_type, resource_id, attributes
        FROM finding_affected_resources
        WHERE finding_id = ANY(%s)
        ORDER BY finding_id, sequence_no
        """,
        (finding_ids,),
    )
    for fid, rtype, rid, attrs in cur.fetchall():
        entry: dict[str, Any] = {"resource_type": rtype, "resource_id": rid}
        if isinstance(attrs, dict):
            entry.update(attrs)
        resources_by_finding[fid].append(entry)

    cur.execute(
        """
        SELECT finding_id, evidence_text
        FROM finding_evidence
        WHERE finding_id = ANY(%s)
        ORDER BY finding_id, sequence_no
        """,
        (finding_ids,),
    )
    for fid, text in cur.fetchall():
        evidence_by_finding[fid].append(text)

    cur.execute(
        """
        SELECT finding_id, missing_text
        FROM finding_missing_information
        WHERE finding_id = ANY(%s)
        ORDER BY finding_id, sequence_no
        """,
        (finding_ids,),
    )
    for fid, text in cur.fetchall():
        missing_by_finding[fid].append(text)

    hydrated: list[dict[str, Any]] = []
    for row in finding_rows:
        fid = row[0]
        hydrated.append(
            {
                "id": fid,
                "run_id": row[1],
                "scenario_id": row[2],
                "title": row[3],
                "status": row[4],
                "severity": row[5],
                "confidence": float(row[6]) if row[6] is not None else None,
                "root_cause": row[7],
                "recommended_fix": row[8],
                "sequence_no": row[9],
                "created_at": _iso_or_none(row[10]),
                "affected_resources": resources_by_finding[fid],
                "evidence": evidence_by_finding[fid],
                "missing_information": missing_by_finding[fid],
            }
        )
    return hydrated


def get_diagnostic_run(
    run_id: int, *, config: DatabaseConfig | None = None
) -> dict[str, Any] | None:
    """Fetch a diagnostic run and its full ordered findings, resources, and evidence."""
    with connection_cursor(config) as (conn, cur):
        cur.execute(
            """
            SELECT
                id,
                account_id,
                region,
                source_mode,
                engine,
                schema_version,
                total_findings,
                confirmed,
                suspected,
                snapshot_collected_at,
                created_at
            FROM diagnostic_runs
            WHERE id = %s
            """,
            (run_id,),
        )
        run_row = cur.fetchone()
        if run_row is None:
            conn.commit()
            return None

        cur.execute(
            """
            SELECT
                id,
                run_id,
                scenario_id,
                title,
                status,
                severity,
                confidence,
                root_cause,
                recommended_action,
                sequence_no,
                created_at
            FROM diagnostic_findings
            WHERE run_id = %s
            ORDER BY sequence_no
            """,
            (run_id,),
        )
        finding_rows = cur.fetchall()
        findings = _hydrate_findings(cur, finding_rows)
        conn.commit()

    return {
        "id": run_row[0],
        "account_id": run_row[1],
        "region": run_row[2],
        "source_mode": run_row[3],
        "engine": run_row[4],
        "schema_version": run_row[5],
        "summary": {
            "total_findings": run_row[6],
            "confirmed": run_row[7],
            "suspected": run_row[8],
        },
        "snapshot_collected_at": _iso_or_none(run_row[9]),
        "created_at": _iso_or_none(run_row[10]),
        "findings": findings,
    }


def list_findings_by_status(
    status: str,
    *,
    run_id: int | None = None,
    limit: int = 50,
    config: DatabaseConfig | None = None,
) -> list[dict[str, Any]]:
    """Query findings filtered by PASS / FAIL / UNKNOWN (optionally for one run)."""
    normalized = _normalize_finding_status(status)
    safe_limit = max(1, min(int(limit), 200))
    clauses = ["status = %s"]
    params: list[Any] = [normalized]
    if run_id is not None:
        clauses.append("run_id = %s")
        params.append(run_id)
    params.append(safe_limit)

    with connection_cursor(config) as (conn, cur):
        cur.execute(
            f"""
            SELECT
                id,
                run_id,
                scenario_id,
                title,
                status,
                severity,
                confidence,
                root_cause,
                recommended_action,
                sequence_no,
                created_at
            FROM diagnostic_findings
            WHERE {' AND '.join(clauses)}
            ORDER BY created_at DESC, sequence_no ASC
            LIMIT %s
            """,
            tuple(params),
        )
        rows = cur.fetchall()
        findings = _hydrate_findings(cur, rows)
        conn.commit()
    return findings


def get_latest_snapshot(
    *,
    account_id: str | None = None,
    region: str | None = None,
    config: DatabaseConfig | None = None,
) -> dict[str, Any] | None:
    """Return the most recent persisted snapshot_json from diagnostic_runs."""
    clauses = ["snapshot_json IS NOT NULL"]
    params: list[Any] = []
    if account_id:
        clauses.append("account_id = %s")
        params.append(account_id)
    if region:
        clauses.append("region = %s")
        params.append(region)

    where_sql = f"WHERE {' AND '.join(clauses)}"
    with connection_cursor(config) as (conn, cur):
        cur.execute(
            f"""
            SELECT
                id,
                account_id,
                region,
                source_mode,
                snapshot_collected_at,
                created_at,
                snapshot_json
            FROM diagnostic_runs
            {where_sql}
            ORDER BY created_at DESC, id DESC
            LIMIT 1
            """,
            tuple(params),
        )
        row = cur.fetchone()
        conn.commit()

    if row is None:
        return None

    return {
        "run_id": row[0],
        "account_id": row[1],
        "region": row[2],
        "source_mode": row[3],
        "snapshot_collected_at": _iso_or_none(row[4]),
        "created_at": _iso_or_none(row[5]),
        "snapshot": row[6] if isinstance(row[6], dict) else {},
    }


def list_findings_for_resource(
    resource_id: str,
    *,
    resource_type: str | None = None,
    limit: int = 50,
    config: DatabaseConfig | None = None,
) -> list[dict[str, Any]]:
    """Return findings affecting a specific AWS resource ID (newest first)."""
    safe_limit = max(1, min(int(limit), 200))
    clauses = ["far.resource_id = %s"]
    params: list[Any] = [resource_id]
    if resource_type:
        clauses.append("far.resource_type = %s")
        params.append(resource_type)
    params.append(safe_limit)

    with connection_cursor(config) as (conn, cur):
        cur.execute(
            f"""
            SELECT DISTINCT
                df.id,
                df.run_id,
                df.scenario_id,
                df.title,
                df.status,
                df.severity,
                df.confidence,
                df.root_cause,
                df.recommended_action,
                df.sequence_no,
                df.created_at
            FROM diagnostic_findings df
            JOIN finding_affected_resources far ON far.finding_id = df.id
            WHERE {' AND '.join(clauses)}
            ORDER BY df.created_at DESC, df.sequence_no ASC
            LIMIT %s
            """,
            tuple(params),
        )
        rows = cur.fetchall()
        findings = _hydrate_findings(cur, rows)
        conn.commit()
    return findings


def get_latest_snapshot(
    *,
    account_id: str | None = None,
    region: str | None = None,
    config: DatabaseConfig | None = None,
) -> dict[str, Any] | None:
    """Return the most recent persisted snapshot_json from diagnostic_runs."""
    clauses = ["snapshot_json IS NOT NULL"]
    params: list[Any] = []
    if account_id:
        clauses.append("account_id = %s")
        params.append(account_id)
    if region:
        clauses.append("region = %s")
        params.append(region)

    where_sql = f"WHERE {' AND '.join(clauses)}"
    with connection_cursor(config) as (conn, cur):
        cur.execute(
            f"""
            SELECT
                id,
                account_id,
                region,
                source_mode,
                snapshot_collected_at,
                created_at,
                snapshot_json
            FROM diagnostic_runs
            {where_sql}
            ORDER BY created_at DESC, id DESC
            LIMIT 1
            """,
            tuple(params),
        )
        row = cur.fetchone()
        conn.commit()

    if row is None:
        return None

    return {
        "run_id": row[0],
        "account_id": row[1],
        "region": row[2],
        "source_mode": row[3],
        "snapshot_collected_at": _iso_or_none(row[4]),
        "created_at": _iso_or_none(row[5]),
        "snapshot": row[6] if isinstance(row[6], dict) else {},
    }
