"""Unit tests for Phase 2 PostgreSQL diagnostic persistence & retrieval."""

from __future__ import annotations

import json
import sys
import unittest
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

ANALYZER_SRC = Path(__file__).resolve().parents[1] / "src"
if str(ANALYZER_SRC) not in sys.path:
    sys.path.insert(0, str(ANALYZER_SRC))

from db.repository import (  # noqa: E402
    get_diagnostic_run,
    get_latest_snapshot,
    list_diagnostic_runs,
    list_findings_by_status,
    list_findings_for_resource,
    save_diagnostic_run,
)


def _sample_result() -> dict:
    return {
        "account_id": "111122223333",
        "region": "ap-south-1",
        "source_mode": "sample",
        "findings": [
            {
                "scenario_id": "EC2_TO_RDS_VPC_CHECK",
                "title": "EC2-to-RDS VPC check",
                "status": "PASS",
                "severity": "INFO",
                "confidence": 1.0,
                "affected_resources": [
                    {
                        "resource_type": "ec2_instance",
                        "resource_id": "i-0a1b2c3d4e5f00501",
                        "vpc_id": "vpc-0a1b2c3d4e5f00001",
                    }
                ],
                "evidence": ["EC2 and RDS belong to the same VPC."],
                "missing_information": [],
                "root_cause": "Both share vpc-0a1b2c3d4e5f00001.",
                "recommended_fix": "No VPC change required.",
            },
            {
                "scenario_id": "EC2_TO_RDS_FLOW_LOG_CHECK",
                "title": "EC2-to-RDS Flow Log check",
                "status": "UNKNOWN",
                "severity": "LOW",
                "confidence": 0.4,
                "affected_resources": [
                    {
                        "resource_type": "rds_instance",
                        "resource_id": "cloudsage-prod-db",
                    }
                ],
                "evidence": [],
                "missing_information": ["No flow_logs section in snapshot."],
                "root_cause": "Missing Flow Logs.",
                "recommended_fix": "Include flow_logs in snapshot.",
            },
        ],
        "summary": {
            "total_findings": 2,
            "confirmed": 0,
            "suspected": 1,
        },
    }


class SaveDiagnosticRunTests(unittest.TestCase):
    def test_saves_run_findings_and_children_in_single_transaction(self) -> None:
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        # 1 run RETURNING id + 2 findings RETURNING id
        mock_cur.fetchone.side_effect = [(42,), (101,), (102,)]

        @contextmanager
        def fake_cursor(_config=None):
            yield mock_conn, mock_cur

        snapshot = {
            "schema_version": "1.0",
            "collected_at": "2026-12-15T05:50:00Z",
        }
        with patch("db.repository.connection_cursor", side_effect=fake_cursor):
            run_id = save_diagnostic_run(_sample_result(), snapshot=snapshot)

        self.assertEqual(run_id, 42)
        mock_conn.commit.assert_called_once()
        mock_conn.rollback.assert_not_called()

        # Verify SQL inserts: 1 run + 2 findings + 2 affected_resources + 1 evidence + 1 missing_info = 7
        self.assertEqual(mock_cur.execute.call_count, 7)

        # Verify recommended_fix mapped to recommended_action column
        first_finding_params = mock_cur.execute.call_args_list[1].args[1]
        self.assertEqual(first_finding_params[7], "No VPC change required.")
        self.assertEqual(first_finding_params[8], 0)

        # Verify extra keys on affected_resource moved into attributes JSON
        first_res_params = mock_cur.execute.call_args_list[2].args[1]
        self.assertEqual(first_res_params[1], "ec2_instance")
        self.assertEqual(first_res_params[2], "i-0a1b2c3d4e5f00501")
        self.assertEqual(
            json.loads(first_res_params[4]), {"vpc_id": "vpc-0a1b2c3d4e5f00001"}
        )

    def test_rolls_back_transaction_when_insert_fails(self) -> None:
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_cur.fetchone.return_value = (42,)
        mock_cur.execute.side_effect = [None, RuntimeError("db write failed")]

        @contextmanager
        def fake_cursor(_config=None):
            yield mock_conn, mock_cur

        with patch("db.repository.connection_cursor", side_effect=fake_cursor):
            with self.assertRaises(RuntimeError):
                save_diagnostic_run(_sample_result())

        mock_conn.rollback.assert_called_once()
        mock_conn.commit.assert_not_called()

    def test_rejects_non_dict_result(self) -> None:
        with self.assertRaises(ValueError):
            save_diagnostic_run("not-a-dict")  # type: ignore[arg-type]


class QueryDiagnosticRunsTests(unittest.TestCase):
    def test_get_diagnostic_run_hydrates_children(self) -> None:
        ts = datetime(2026, 12, 20, 4, 0, tzinfo=timezone.utc)
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_cur.fetchone.return_value = (
            7,
            "111122223333",
            "ap-south-1",
            "sample",
            "deterministic-python",
            "1.0",
            1,
            1,
            0,
            ts,
            ts,
        )
        mock_cur.fetchall.side_effect = [
            # diagnostic_findings
            [
                (
                    10,
                    7,
                    "EC2_TO_RDS_SECURITY_GROUP_CHECK",
                    "EC2-to-RDS security group check",
                    "FAIL",
                    "HIGH",
                    1.0,
                    "RDS SG blocks EC2.",
                    "Add TCP 5432 ingress rule.",
                    0,
                    ts,
                )
            ],
            # finding_affected_resources
            [(10, "rds_instance", "cloudsage-prod-db", {"port": 5432})],
            # finding_evidence
            [(10, "[FAIL] Missing ingress rule.")],
            # finding_missing_information
            [],
        ]

        @contextmanager
        def fake_cursor(_config=None):
            yield mock_conn, mock_cur

        with patch("db.repository.connection_cursor", side_effect=fake_cursor):
            run = get_diagnostic_run(7)

        self.assertIsNotNone(run)
        assert run is not None
        self.assertEqual(run["id"], 7)
        self.assertEqual(run["summary"], {"total_findings": 1, "confirmed": 1, "suspected": 0})
        self.assertEqual(len(run["findings"]), 1)
        finding = run["findings"][0]
        self.assertEqual(finding["status"], "FAIL")
        self.assertEqual(finding["recommended_fix"], "Add TCP 5432 ingress rule.")
        self.assertEqual(
            finding["affected_resources"],
            [{"resource_type": "rds_instance", "resource_id": "cloudsage-prod-db", "port": 5432}],
        )
        self.assertEqual(finding["evidence"], ["[FAIL] Missing ingress rule."])
        self.assertEqual(finding["missing_information"], [])

    def test_get_diagnostic_run_returns_none_when_missing(self) -> None:
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_cur.fetchone.return_value = None

        @contextmanager
        def fake_cursor(_config=None):
            yield mock_conn, mock_cur

        with patch("db.repository.connection_cursor", side_effect=fake_cursor):
            self.assertIsNone(get_diagnostic_run(9999))

    def test_list_diagnostic_runs_applies_filters(self) -> None:
        ts = datetime(2026, 12, 20, 4, 0, tzinfo=timezone.utc)
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_cur.fetchall.return_value = [
            (1, "111122223333", "ap-south-1", "sample", "deterministic-python", "1.0", 8, 4, 0, ts, ts)
        ]

        @contextmanager
        def fake_cursor(_config=None):
            yield mock_conn, mock_cur

        with patch("db.repository.connection_cursor", side_effect=fake_cursor):
            runs = list_diagnostic_runs(limit=10, account_id="111122223333", region="ap-south-1")

        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["total_findings"], 8)
        query, params = mock_cur.execute.call_args.args
        self.assertIn("account_id = %s", query)
        self.assertIn("region = %s", query)
        self.assertEqual(params, ("111122223333", "ap-south-1", 10))

    def test_list_findings_by_status_and_resource(self) -> None:
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_cur.fetchall.side_effect = [[], []]

        @contextmanager
        def fake_cursor(_config=None):
            yield mock_conn, mock_cur

        with patch("db.repository.connection_cursor", side_effect=fake_cursor):
            self.assertEqual(list_findings_by_status("fail", run_id=3), [])
            self.assertEqual(list_findings_for_resource("cloudsage-prod-db"), [])

    def test_get_latest_snapshot_returns_snapshot_payload(self) -> None:
        ts = datetime(2026, 12, 20, 4, 0, tzinfo=timezone.utc)
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_cur.fetchone.return_value = (
            1,
            "111122223333",
            "ap-south-1",
            "sample",
            ts,
            ts,
            {"resources": {"vpcs": []}, "alerts": []},
        )

        @contextmanager
        def fake_cursor(_config=None):
            yield mock_conn, mock_cur

        with patch("db.repository.connection_cursor", side_effect=fake_cursor):
            snap = get_latest_snapshot()

        self.assertIsNotNone(snap)
        assert snap is not None
        self.assertEqual(snap["run_id"], 1)
        self.assertIn("resources", snap["snapshot"])


if __name__ == "__main__":
    unittest.main()
