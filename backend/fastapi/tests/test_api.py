"""Unit tests for the CloudSage AI FastAPI backend."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

FASTAPI_ROOT = Path(__file__).resolve().parents[1]
if str(FASTAPI_ROOT) not in sys.path:
    sys.path.insert(0, str(FASTAPI_ROOT))

from app.main import app  # noqa: E402


class FastAPIBackendTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app)

    def test_health_endpoint(self) -> None:
        with patch(
            "app.services.check_connection",
            return_value={"ok": True, "database": "cloudsage"},
        ):
            resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["service"], "cloudsage-fastapi")
        self.assertEqual(body["status"], "UP")
        self.assertTrue(body["database"]["ok"])

    def test_list_runs_and_get_latest(self) -> None:
        sample_run = {
            "id": 1,
            "account_id": "111122223333",
            "region": "ap-south-1",
            "source_mode": "sample",
            "summary": {"total_findings": 8, "confirmed": 4, "suspected": 0},
            "findings": [],
        }
        with (
            patch("app.services.list_diagnostic_runs", return_value=[sample_run]),
            patch("app.services.get_diagnostic_run", return_value=sample_run),
        ):
            runs_resp = self.client.get("/api/diagnostics/runs")
            latest_resp = self.client.get("/api/diagnostics/runs/latest")

        self.assertEqual(runs_resp.status_code, 200)
        self.assertEqual(runs_resp.json()["count"], 1)
        self.assertEqual(latest_resp.status_code, 200)
        self.assertEqual(latest_resp.json()["id"], 1)

    def test_missing_run_returns_404(self) -> None:
        with patch("app.services.get_diagnostic_run", return_value=None):
            resp = self.client.get("/api/diagnostics/runs/999")
        self.assertEqual(resp.status_code, 404)

    def test_findings_filter_by_status(self) -> None:
        sample_findings = [
            {
                "id": 3,
                "run_id": 1,
                "scenario_id": "EC2_TO_RDS_SECURITY_GROUP_CHECK",
                "status": "FAIL",
            }
        ]
        with patch("app.services.list_findings_by_status", return_value=sample_findings):
            resp = self.client.get("/api/diagnostics/findings?status=FAIL")

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["count"], 1)
        self.assertEqual(
            resp.json()["findings"][0]["scenario_id"],
            "EC2_TO_RDS_SECURITY_GROUP_CHECK",
        )

    def test_trigger_diagnostic_run_executes_pipeline(self) -> None:
        sample_snapshot = {
            "account_id": "111122223333",
            "region": "ap-south-1",
            "source_mode": "sample",
            "resources": {},
            "alerts": [],
            "flow_logs": [],
        }
        sample_result = {
            "account_id": "111122223333",
            "region": "ap-south-1",
            "source_mode": "sample",
            "findings": [],
            "summary": {"total_findings": 0, "confirmed": 0, "suspected": 0},
        }
        saved_run = {"id": 5, **sample_result}

        with (
            patch("app.services._collect_snapshot", return_value=sample_snapshot),
            patch("app.services.analyzer.analyze_snapshot", return_value=sample_result),
            patch("app.services.save_diagnostic_run", return_value=5),
            patch("app.services.get_diagnostic_run", return_value=saved_run),
        ):
            resp = self.client.post("/api/diagnostics/run", json={"use_sample_data": True})

        self.assertEqual(resp.status_code, 201)
        self.assertEqual(resp.json()["id"], 5)

    def test_resources_alerts_and_incidents_endpoints(self) -> None:
        snapshot_record = {
            "run_id": 1,
            "account_id": "111122223333",
            "region": "ap-south-1",
            "source_mode": "sample",
            "snapshot_collected_at": "2026-12-15T05:50:00Z",
            "snapshot": {
                "resources": {
                    "ec2_instances": [{"instance_id": "i-0a1b2c3d4e5f00501"}],
                    "rds_instances": [{"db_instance_id": "cloudsage-prod-db"}],
                },
                "alerts": [{"alarm_name": "HighCPU-cloudsage-app-server-1"}],
            },
        }
        latest_run = {
            "id": 1,
            "account_id": "111122223333",
            "region": "ap-south-1",
            "created_at": "2026-12-20T12:36:33Z",
            "findings": [
                {"scenario_id": "EC2_TO_RDS_VPC_CHECK", "status": "PASS"},
                {"scenario_id": "EC2_TO_RDS_DNS_CHECK", "status": "UNKNOWN"},
                {"scenario_id": "EC2_TO_RDS_SECURITY_GROUP_CHECK", "status": "FAIL"},
            ],
        }

        with (
            patch("app.services.get_latest_snapshot", return_value=snapshot_record),
            patch("app.services.list_diagnostic_runs", return_value=[{"id": 1}]),
            patch("app.services.get_diagnostic_run", return_value=latest_run),
        ):
            res_resp = self.client.get("/api/resources?service=ec2_instances")
            alerts_resp = self.client.get("/api/alerts")
            inc_resp = self.client.get("/api/incidents")

        self.assertEqual(res_resp.status_code, 200)
        self.assertEqual(list(res_resp.json()["resources"].keys()), ["ec2_instances"])
        self.assertEqual(alerts_resp.status_code, 200)
        self.assertEqual(len(alerts_resp.json()["alerts"]), 1)
        self.assertEqual(inc_resp.status_code, 200)
        self.assertEqual(inc_resp.json()["total"], 2)
        self.assertEqual(inc_resp.json()["incidents"][0]["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
