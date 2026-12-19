"""Step 3 — EC2 CPU utilization check unit tests."""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SAMPLE_DIR = ROOT / "sample-data"
ANALYZER_SRC = Path(__file__).resolve().parents[1] / "src"
if str(ANALYZER_SRC) not in sys.path:
    sys.path.insert(0, str(ANALYZER_SRC))

import analyzer  # noqa: E402

EC2_ID = "i-0a1b2c3d4e5f00501"


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _ec2_indexed(alerts: list[dict] | None = None) -> tuple[dict, dict]:
    inventory = _load_json(SAMPLE_DIR / "sample_aws_inventory.json")
    if alerts is None:
        alerts = list(_load_json(SAMPLE_DIR / "sample_cloudwatch_alerts.json").get("alerts") or [])
    snapshot = dict(inventory)
    snapshot["alerts"] = alerts
    indexed = analyzer.index_snapshot(snapshot)
    pairs, _ = analyzer.identify_ec2_and_rds_targets(indexed)
    return pairs[0][0], indexed


def _cpu_alert(**overrides: object) -> dict:
    base = {
        "alarm_name": "HighCPU-cloudsage-app-server-1",
        "resource_id": EC2_ID,
        "service": "EC2",
        "metric_name": "CPUUtilization",
        "severity": "HIGH",
        "state": "ALARM",
        "threshold": 85.0,
        "current_value": 92.4,
        "title": "High CPU Utilization",
        "description": "CPU high",
        "status": "OPEN",
        "detected_at": "2026-12-15T05:47:00Z",
    }
    base.update(overrides)
    return base


class CheckEc2CpuUtilizationTests(unittest.TestCase):
    def test_sample_alerts_fail(self) -> None:
        ec2, indexed = _ec2_indexed()
        result = analyzer.check_ec2_cpu_utilization(ec2, indexed)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["instance_id"], EC2_ID)
        self.assertEqual(result["current_value"], 92.4)
        self.assertEqual(result["threshold"], 85.0)
        self.assertEqual(result["alarm_state"], "ALARM")
        self.assertTrue(any("[FAIL]" in line for line in result["evidence"]))
        self.assertTrue(any("process" in c.lower() for c in result["caveats"]))

    def test_below_threshold_pass(self) -> None:
        ec2, indexed = _ec2_indexed(
            [_cpu_alert(state="OK", status="RESOLVED", current_value=40.0)]
        )
        result = analyzer.check_ec2_cpu_utilization(ec2, indexed)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["current_value"], 40.0)

    def test_equal_to_threshold_fail(self) -> None:
        ec2, indexed = _ec2_indexed([_cpu_alert(current_value=85.0, state="ALARM")])
        result = analyzer.check_ec2_cpu_utilization(ec2, indexed)
        self.assertEqual(result["status"], "FAIL")

    def test_missing_alerts_unknown(self) -> None:
        ec2, indexed = _ec2_indexed([])
        result = analyzer.check_ec2_cpu_utilization(ec2, indexed)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertTrue(result["missing_information"])

    def test_missing_current_value_unknown(self) -> None:
        ec2, indexed = _ec2_indexed([_cpu_alert(current_value=None)])
        result = analyzer.check_ec2_cpu_utilization(ec2, indexed)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertIsNone(result["current_value"])
        self.assertTrue(any("current_value" in item for item in result["missing_information"]))

    def test_wrong_resource_ignored(self) -> None:
        ec2, indexed = _ec2_indexed(
            [_cpu_alert(resource_id="i-other", current_value=99.0)]
        )
        result = analyzer.check_ec2_cpu_utilization(ec2, indexed)
        self.assertEqual(result["status"], "UNKNOWN")

    def test_non_cpu_alerts_ignored(self) -> None:
        alerts = [
            {
                "alarm_name": "AppToRDS-ConnectionTimeout",
                "resource_id": EC2_ID,
                "service": "EC2",
                "metric_name": "DBConnectionFailures",
                "state": "ALARM",
                "threshold": 1.0,
                "current_value": 18.0,
                "status": "OPEN",
            }
        ]
        ec2, indexed = _ec2_indexed(alerts)
        result = analyzer.check_ec2_cpu_utilization(ec2, indexed)
        self.assertEqual(result["status"], "UNKNOWN")

    def test_uses_default_threshold_when_alert_omits_it(self) -> None:
        ec2, indexed = _ec2_indexed(
            [_cpu_alert(threshold=None, current_value=90.0, state="ALARM")]
        )
        result = analyzer.check_ec2_cpu_utilization(ec2, indexed)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["threshold"], analyzer.DEFAULT_EC2_CPU_THRESHOLD)

    def test_inconsistent_alarm_below_threshold_unknown(self) -> None:
        ec2, indexed = _ec2_indexed(
            [_cpu_alert(current_value=50.0, state="ALARM", status="OPEN")]
        )
        result = analyzer.check_ec2_cpu_utilization(ec2, indexed)
        self.assertEqual(result["status"], "UNKNOWN")

    def test_missing_instance_id_unknown(self) -> None:
        ec2, indexed = _ec2_indexed()
        ec2 = copy.deepcopy(ec2)
        ec2["instance_id"] = ""
        result = analyzer.check_ec2_cpu_utilization(ec2, indexed)
        self.assertEqual(result["status"], "UNKNOWN")

    def test_build_cpu_finding_fail_shape(self) -> None:
        ec2, indexed = _ec2_indexed()
        check = analyzer.check_ec2_cpu_utilization(ec2, indexed)
        finding = analyzer.build_cpu_finding(ec2, check)
        self.assertEqual(finding["scenario_id"], "EC2_HIGH_CPU_CHECK")
        self.assertEqual(finding["status"], "FAIL")
        self.assertEqual(finding["severity"], "HIGH")
        self.assertIn("recommended_fix", finding)

    def test_build_cpu_finding_pass_shape(self) -> None:
        ec2, indexed = _ec2_indexed(
            [_cpu_alert(state="OK", status="RESOLVED", current_value=40.0)]
        )
        check = analyzer.check_ec2_cpu_utilization(ec2, indexed)
        finding = analyzer.build_cpu_finding(ec2, check)
        self.assertEqual(finding["status"], "PASS")
        self.assertEqual(finding["severity"], "INFO")

    def test_build_cpu_finding_unknown_shape(self) -> None:
        ec2, indexed = _ec2_indexed([])
        check = analyzer.check_ec2_cpu_utilization(ec2, indexed)
        finding = analyzer.build_cpu_finding(ec2, check)
        self.assertEqual(finding["status"], "UNKNOWN")
        self.assertEqual(finding["severity"], "LOW")
        self.assertTrue(finding["missing_information"])

    def test_analyze_snapshot_integrates_cpu_fail(self) -> None:
        inventory = _load_json(SAMPLE_DIR / "sample_aws_inventory.json")
        snapshot = dict(inventory)
        snapshot["alerts"] = list(
            _load_json(SAMPLE_DIR / "sample_cloudwatch_alerts.json").get("alerts") or []
        )
        result = analyzer.analyze_snapshot(snapshot)
        by_id = {f["scenario_id"]: f for f in result["findings"]}
        self.assertIn("EC2_HIGH_CPU_CHECK", by_id)
        self.assertEqual(by_id["EC2_HIGH_CPU_CHECK"]["status"], "FAIL")
        self.assertEqual(result["summary"]["total_findings"], 8)


if __name__ == "__main__":
    unittest.main()
