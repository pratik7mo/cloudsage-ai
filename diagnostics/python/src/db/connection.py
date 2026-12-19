"""PostgreSQL connection helpers (no analyzer dependency)."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterator

import psycopg

from .config import DatabaseConfig, load_database_config


def get_connection(config: DatabaseConfig | None = None) -> psycopg.Connection:
    """Open a new psycopg connection. Caller must close it (or use connection_cursor)."""
    cfg = config or load_database_config()
    return psycopg.connect(cfg.dsn(), autocommit=False)


@contextmanager
def connection_cursor(
    config: DatabaseConfig | None = None,
) -> Iterator[tuple[psycopg.Connection, psycopg.Cursor[Any]]]:
    """Yield (connection, cursor) and close both; rolls back on error if still open."""
    conn = get_connection(config)
    try:
        with conn.cursor() as cur:
            yield conn, cur
    finally:
        conn.close()


def check_connection(config: DatabaseConfig | None = None) -> dict[str, Any]:
    """Verify connectivity and that Phase 2 diagnostic tables exist.

    Returns a small status dict. Raises on connection failure.
    """
    cfg = config or load_database_config()
    required = (
        "diagnostic_runs",
        "diagnostic_findings",
        "finding_affected_resources",
        "finding_evidence",
        "finding_missing_information",
    )
    with connection_cursor(cfg) as (conn, cur):
        cur.execute("SELECT current_database(), current_user, version()")
        database, user, version = cur.fetchone()
        cur.execute(
            """
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = 'public'
              AND table_name = ANY(%s)
            ORDER BY table_name
            """,
            (list(required),),
        )
        found = [row[0] for row in cur.fetchall()]
        missing = [name for name in required if name not in found]
        conn.commit()

    return {
        "ok": not missing,
        "host": cfg.host,
        "port": cfg.port,
        "database": database,
        "user": user,
        "version": version.split("\n")[0] if isinstance(version, str) else version,
        "tables_found": found,
        "tables_missing": missing,
    }


if __name__ == "__main__":
    import json

    try:
        result = check_connection()
    except Exception as exc:  # noqa: BLE001 — CLI surface
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        raise SystemExit(1) from exc
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["ok"] else 2)
