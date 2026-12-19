"""Step 4 — database config/connection unit tests (no live DB required for config)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

ANALYZER_SRC = Path(__file__).resolve().parents[1] / "src"
if str(ANALYZER_SRC) not in sys.path:
    sys.path.insert(0, str(ANALYZER_SRC))

from db.config import load_database_config  # noqa: E402
from db.connection import check_connection  # noqa: E402


class DatabaseConfigTests(unittest.TestCase):
    def test_parse_database_url(self) -> None:
        cfg = load_database_config(
            url="postgresql://postgres:secret@localhost:5432/cloudsage"
        )
        self.assertEqual(cfg.host, "localhost")
        self.assertEqual(cfg.port, 5432)
        self.assertEqual(cfg.database, "cloudsage")
        self.assertEqual(cfg.user, "postgres")
        self.assertEqual(cfg.password, "secret")

    def test_missing_url_raises(self) -> None:
        with patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(ValueError):
                load_database_config(url="")

    def test_invalid_scheme_raises(self) -> None:
        with self.assertRaises(ValueError):
            load_database_config(url="mysql://user:pass@localhost:3306/db")


class DatabaseCheckConnectionTests(unittest.TestCase):
    def test_check_connection_reports_missing_tables(self) -> None:
        mock_cur = MagicMock()
        mock_cur.fetchone.return_value = ("cloudsage", "postgres", "PostgreSQL 18.0")
        mock_cur.fetchall.return_value = [("diagnostic_runs",)]
        mock_conn = MagicMock()

        with patch("db.connection.get_connection", return_value=mock_conn):
            with patch.object(mock_conn, "cursor") as cursor_cm:
                cursor_cm.return_value.__enter__.return_value = mock_cur
                cursor_cm.return_value.__exit__.return_value = False
                result = check_connection(
                    load_database_config(
                        url="postgresql://postgres:secret@localhost:5432/cloudsage"
                    )
                )

        self.assertFalse(result["ok"])
        self.assertEqual(result["tables_found"], ["diagnostic_runs"])
        self.assertIn("diagnostic_findings", result["tables_missing"])


if __name__ == "__main__":
    unittest.main()
