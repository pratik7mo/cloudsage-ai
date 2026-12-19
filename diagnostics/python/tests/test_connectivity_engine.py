"""Steps 2–3 — Combined connectivity finding + full diagnostic engine scenarios."""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SAMPLE_DIR = ROOT / "sample-data"
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "dns"
ANALYZER_SRC = Path(__file__).resolve().parents[1] / "src"
if str(ANALYZER_SRC) not in sys.path:
    sys.path.insert(0, str(ANALYZER_SRC))

import analyzer  # noqa: E402

EC2_SG = "sg-0a1b2c3d4e5f00401"
RDS_SG = "sg-0a1b2c3d4e5f00402"
APP_SUBNET = "subnet-0a1b2c3d4e5f00102"
DB_SUBNET = "subnet-0a1b2c3d4e5f00103"


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _dns_lookups() -> list[dict]:
    return list(_load_json(SAMPLE_DIR / "sample_dns_lookups.json").get("lookups") or [])


def _flow_logs() -> list[dict]:
    return list(_load_json(SAMPLE_DIR / "sample_vpc_flow_logs.json").get("records") or [])


def _fixture_dns(name: str) -> list[dict]:
    return list(_load_json(FIXTURES_DIR / name).get("lookups") or [])


def _base_inventory() -> dict:
    return copy.deepcopy(_load_json(SAMPLE_DIR / "sample_aws_inventory.json"))


def _cpu_ok_alerts() -> list[dict]:
    return [
        {
            "alarm_name": "HighCPU-cloudsage-app-server-1",
            "resource_id": "i-0a1b2c3d4e5f00501",
            "service": "EC2",
            "metric_name": "CPUUtilization",
            "severity": "INFO",
            "state": "OK",
            "threshold": 85.0,
            "current_value": 35.0,
            "title": "CPU OK",
            "description": "CPU below threshold",
            "status": "RESOLVED",
            "detected_at": "2026-12-15T05:47:00Z",
        }
    ]


def _accept_only_flow_logs() -> list[dict]:
    return [
        row
        for row in _flow_logs()
        if row.get("action") == "ACCEPT" and row.get("dst_port") == 5432
    ]


def _allow_rds_from_ec2_sg(snapshot: dict) -> None:
    """Fix sample SG misconfiguration so RDS ingress allows the app SG."""
    for sg in snapshot.get("resources", {}).get("security_groups", []):
        if sg.get("group_id") != RDS_SG:
            continue
        sg["ingress_rules"] = [
            {
                "protocol": "tcp",
                "from_port": 5432,
                "to_port": 5432,
                "source_cidr": None,
                "source_security_group_id": EC2_SG,
                "description": "Allow PostgreSQL from app SG",
            }
        ]


def _deny_nacl_outbound_5432(snapshot: dict) -> None:
    """Make the app-subnet NACL deny outbound TCP 5432 to the DB subnet."""
    for nacl in snapshot.get("resources", {}).get("network_acls", []):
        if APP_SUBNET not in (nacl.get("subnet_ids") or []):
            continue
        entries = list(nacl.get("entries") or [])
        entries.insert(
            0,
            {
                "rule_number": 90,
                "protocol": "tcp",
                "from_port": 5432,
                "to_port": 5432,
                "cidr_block": "10.0.21.0/24",
                "rule_action": "deny",
                "egress": True,
            },
        )
        nacl["entries"] = entries


def _statuses(result: dict) -> dict[str, str]:
    return {f["scenario_id"]: f["status"] for f in result["findings"]}


def _combined(result: dict) -> dict:
    return next(f for f in result["findings"] if f["scenario_id"] == "EC2_TO_RDS_CONNECTIVITY")


class CombinedConnectivityFindingTests(unittest.TestCase):
    def test_sample_combined_fail_lists_checks(self) -> None:
        snapshot = _base_inventory()
        snapshot["flow_logs"] = _flow_logs()
        snapshot["dns_lookups"] = _dns_lookups()
        result = analyzer.analyze_snapshot(snapshot)
        combined = _combined(result)
        self.assertEqual(combined["status"], "FAIL")
        self.assertEqual(combined["title"], "EC2-to-RDS connectivity diagnosis")
        evidence_text = "\n".join(combined["evidence"])
        self.assertIn("Security Group: FAIL", evidence_text)
        self.assertIn("VPC Flow Logs: FAIL", evidence_text)
        self.assertIn("DNS resolution: PASS", evidence_text)
        self.assertIn("VPC connectivity: PASS", evidence_text)
        self.assertTrue(
            "Flow Logs" in combined["root_cause"]
            or "Security Group" in combined["root_cause"]
        )

    def test_analyze_snapshot_emits_eight_findings(self) -> None:
        snapshot = _base_inventory()
        snapshot["flow_logs"] = _flow_logs()
        snapshot["dns_lookups"] = _dns_lookups()
        result = analyzer.analyze_snapshot(snapshot)
        self.assertEqual(result["summary"]["total_findings"], 8)
        self.assertIn("EC2_TO_RDS_CONNECTIVITY", _statuses(result))
        self.assertIn("EC2_HIGH_CPU_CHECK", _statuses(result))


class DiagnosticEngineScenarioTests(unittest.TestCase):
    def test_healthy_ec2_to_rds_connectivity(self) -> None:
        snapshot = _base_inventory()
        _allow_rds_from_ec2_sg(snapshot)
        snapshot["flow_logs"] = _accept_only_flow_logs()
        snapshot["dns_lookups"] = _dns_lookups()
        snapshot["alerts"] = _cpu_ok_alerts()
        result = analyzer.analyze_snapshot(snapshot)
        by_id = _statuses(result)
        self.assertEqual(by_id["EC2_TO_RDS_VPC_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_PRIVATE_IP_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_SECURITY_GROUP_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_NACL_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_FLOW_LOG_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_DNS_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_CONNECTIVITY"], "PASS")
        self.assertEqual(by_id["EC2_HIGH_CPU_CHECK"], "PASS")
        self.assertEqual(result["summary"]["confirmed"], 0)
        self.assertEqual(result["summary"]["suspected"], 0)

    def test_security_group_misconfiguration(self) -> None:
        snapshot = _base_inventory()
        snapshot["flow_logs"] = _accept_only_flow_logs()
        snapshot["dns_lookups"] = _dns_lookups()
        result = analyzer.analyze_snapshot(snapshot)
        by_id = _statuses(result)
        self.assertEqual(by_id["EC2_TO_RDS_SECURITY_GROUP_CHECK"], "FAIL")
        self.assertEqual(by_id["EC2_TO_RDS_FLOW_LOG_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_DNS_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_CONNECTIVITY"], "FAIL")
        combined = _combined(result)
        self.assertIn("Security Group", combined["root_cause"])

    def test_nacl_misconfiguration(self) -> None:
        snapshot = _base_inventory()
        _allow_rds_from_ec2_sg(snapshot)
        _deny_nacl_outbound_5432(snapshot)
        snapshot["flow_logs"] = _accept_only_flow_logs()
        snapshot["dns_lookups"] = _dns_lookups()
        result = analyzer.analyze_snapshot(snapshot)
        by_id = _statuses(result)
        self.assertEqual(by_id["EC2_TO_RDS_SECURITY_GROUP_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_NACL_CHECK"], "FAIL")
        self.assertEqual(by_id["EC2_TO_RDS_CONNECTIVITY"], "FAIL")
        combined = _combined(result)
        self.assertIn("Network ACL", combined["root_cause"])

    def test_dns_resolution_failure(self) -> None:
        snapshot = _base_inventory()
        _allow_rds_from_ec2_sg(snapshot)
        snapshot["flow_logs"] = _accept_only_flow_logs()
        snapshot["dns_lookups"] = _fixture_dns("failed_lookup.json")
        result = analyzer.analyze_snapshot(snapshot)
        by_id = _statuses(result)
        self.assertEqual(by_id["EC2_TO_RDS_DNS_CHECK"], "FAIL")
        self.assertEqual(by_id["EC2_TO_RDS_CONNECTIVITY"], "FAIL")
        combined = _combined(result)
        self.assertIn("DNS", combined["root_cause"])

    def test_flow_logs_rejected_traffic(self) -> None:
        snapshot = _base_inventory()
        _allow_rds_from_ec2_sg(snapshot)
        snapshot["flow_logs"] = _flow_logs()  # ACCEPT + REJECT mixed
        snapshot["dns_lookups"] = _dns_lookups()
        result = analyzer.analyze_snapshot(snapshot)
        by_id = _statuses(result)
        self.assertEqual(by_id["EC2_TO_RDS_SECURITY_GROUP_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_FLOW_LOG_CHECK"], "FAIL")
        self.assertEqual(by_id["EC2_TO_RDS_CONNECTIVITY"], "FAIL")
        combined = _combined(result)
        self.assertIn("Flow Logs", combined["root_cause"])
        self.assertTrue(
            any("rejected" in combined["recommended_fix"].lower() for _ in [0])
            or "rejected" in combined["recommended_fix"].lower()
        )

    def test_multiple_simultaneous_failures(self) -> None:
        snapshot = _base_inventory()
        # Keep SG broken, keep mixed REJECT flow logs, fail DNS.
        snapshot["flow_logs"] = _flow_logs()
        snapshot["dns_lookups"] = _fixture_dns("failed_lookup.json")
        result = analyzer.analyze_snapshot(snapshot)
        by_id = _statuses(result)
        self.assertEqual(by_id["EC2_TO_RDS_SECURITY_GROUP_CHECK"], "FAIL")
        self.assertEqual(by_id["EC2_TO_RDS_FLOW_LOG_CHECK"], "FAIL")
        self.assertEqual(by_id["EC2_TO_RDS_DNS_CHECK"], "FAIL")
        self.assertEqual(by_id["EC2_TO_RDS_CONNECTIVITY"], "FAIL")
        combined = _combined(result)
        evidence_text = "\n".join(combined["evidence"])
        self.assertIn("Security Group: FAIL", evidence_text)
        self.assertIn("VPC Flow Logs: FAIL", evidence_text)
        self.assertIn("DNS resolution: FAIL", evidence_text)
        self.assertGreaterEqual(result["summary"]["confirmed"], 4)

    def test_insufficient_evidence_unknown_not_pass(self) -> None:
        snapshot = _base_inventory()
        _allow_rds_from_ec2_sg(snapshot)
        # No flow_logs, no dns_lookups.
        result = analyzer.analyze_snapshot(snapshot)
        by_id = _statuses(result)
        self.assertEqual(by_id["EC2_TO_RDS_SECURITY_GROUP_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_FLOW_LOG_CHECK"], "UNKNOWN")
        self.assertEqual(by_id["EC2_TO_RDS_DNS_CHECK"], "UNKNOWN")
        self.assertEqual(by_id["EC2_TO_RDS_CONNECTIVITY"], "UNKNOWN")
        self.assertNotEqual(by_id["EC2_TO_RDS_FLOW_LOG_CHECK"], "PASS")
        self.assertNotEqual(by_id["EC2_TO_RDS_DNS_CHECK"], "PASS")
        self.assertGreaterEqual(result["summary"]["suspected"], 1)


if __name__ == "__main__":
    unittest.main()
