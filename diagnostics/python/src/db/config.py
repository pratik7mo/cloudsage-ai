"""Database configuration from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse


def _load_dotenv_if_present() -> None:
    """Load diagnostics/python/.env when python-dotenv is installed."""
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    env_path = Path(__file__).resolve().parents[2] / ".env"
    if env_path.exists():
        load_dotenv(env_path)


@dataclass(frozen=True)
class DatabaseConfig:
    """Parsed PostgreSQL connection settings."""

    url: str
    host: str
    port: int
    database: str
    user: str
    password: str

    def dsn(self) -> str:
        """libpq-style DSN for psycopg."""
        return (
            f"host={self.host} port={self.port} dbname={self.database} "
            f"user={self.user} password={self.password}"
        )


def load_database_config(*, url: str | None = None) -> DatabaseConfig:
    """Load config from DATABASE_URL (or an explicit url override).

    Expected format:
      postgresql://USER:PASSWORD@HOST:PORT/DATABASE
    """
    if url is None:
        _load_dotenv_if_present()
        raw = (os.getenv("DATABASE_URL") or "").strip()
    else:
        raw = url.strip()
    if not raw:
        raise ValueError(
            "DATABASE_URL is not set. Example: "
            "postgresql://postgres:YOUR_PASSWORD@localhost:5432/cloudsage"
        )

    parsed = urlparse(raw)
    if parsed.scheme not in {"postgres", "postgresql"}:
        raise ValueError(
            f"DATABASE_URL scheme must be postgresql:// (got {parsed.scheme!r})."
        )
    if not parsed.hostname:
        raise ValueError("DATABASE_URL is missing a host.")
    if not parsed.path or parsed.path == "/":
        raise ValueError("DATABASE_URL is missing a database name.")

    database = parsed.path.lstrip("/")
    user = parsed.username or ""
    password = parsed.password or ""
    if not user:
        raise ValueError("DATABASE_URL is missing a username.")

    return DatabaseConfig(
        url=raw,
        host=parsed.hostname,
        port=int(parsed.port or 5432),
        database=database,
        user=user,
        password=password,
    )
