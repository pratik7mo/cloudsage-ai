"""PostgreSQL access for CloudSage diagnostic persistence (separate from analyzer)."""

from .config import DatabaseConfig, load_database_config
from .connection import check_connection, connection_cursor, get_connection
from .repository import (
    get_diagnostic_run,
    get_latest_snapshot,
    list_diagnostic_runs,
    list_findings_by_status,
    list_findings_for_resource,
    save_diagnostic_run,
)

__all__ = [
    "DatabaseConfig",
    "load_database_config",
    "get_connection",
    "connection_cursor",
    "check_connection",
    "save_diagnostic_run",
    "list_diagnostic_runs",
    "get_diagnostic_run",
    "get_latest_snapshot",
    "list_findings_by_status",
    "list_findings_for_resource",
]
