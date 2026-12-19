"""Step 7 — VPC Flow Logs scenario tests for the EC2-to-RDS path."""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

# tests/ -> python/ -> diagnostics/ -> cloudsage-ai/
ROOT = Path(__file__).resolve().parents[3]
SAMPLE_DIR = ROOT / "sample-data"
ANALYZER_SRC = Path(__file__).resolve().parents[1] / "src"
if str(ANALYZER_SRC) not in sys.path:
    sys.path.insert(0, str(ANALYZER_SRC))

import analyzer  # noqa: E402


def _load_inventory() -> dict:
    return json.loads((SAMPLE_DIR / "sample_aws_inventory.json").read_text(encoding="utf-8"))


def _load_flow_logs() -> list[dict]:
    raw = json.loads((SAMPLE_DIR / "sample_vpc_flow_logs.json").read_text(encoding="utf-8"))
    # Sample rows are already in the normalized snake_case shape.
    return list(raw.get("records") or [])


def _indexed_with_logs(logs: list[dict] | None = None) -> tuple[dict, dict, dict]:
    inventory = _load_inventory()
    indexed = analyzer.index_snapshot(inventory)
    indexed["flow_logs"] = list(logs if logs is not None else _load_flow_logs())
    pairs, _ = analyzer.identify_ec2_and_rds_targets(indexed)
    ec2, rds = pairs[0]
    return ec2, rds, indexed


class FlowLogsIntegrationTests(unittest.TestCase):
    def test_inventory_only_is_unknown(self) -> None:
        inventory = _load_inventory()
        result = analyzer.analyze_snapshot(inventory)
        flow = next(f for f in result["findings"] if f["scenario_id"] == "EC2_TO_RDS_FLOW_LOG_CHECK")
        self.assertEqual(flow["status"], "UNKNOWN")
        self.assertTrue(
            any("no flow_logs" in str(item).lower() or "collector" in str(item).lower() for item in flow["missing_information"])
            or any("no flow_logs" in line.lower() or "collector" in line.lower() for line in flow["evidence"])
        )

    def test_sample_flow_logs_integrated_fail_mixed(self) -> None:
        inventory = _load_inventory()
        snapshot = dict(inventory)
        snapshot["flow_logs"] = _load_flow_logs()
        result = analyzer.analyze_snapshot(snapshot)
        by_id = {f["scenario_id"]: f["status"] for f in result["findings"]}
        self.assertEqual(by_id["EC2_TO_RDS_VPC_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_PRIVATE_IP_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_SECURITY_GROUP_CHECK"], "FAIL")
        self.assertEqual(by_id["EC2_TO_RDS_NACL_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_FLOW_LOG_CHECK"], "FAIL")
        self.assertEqual(by_id["EC2_TO_RDS_DNS_CHECK"], "UNKNOWN")
        self.assertEqual(by_id["EC2_TO_RDS_CONNECTIVITY"], "FAIL")
        self.assertEqual(by_id["EC2_HIGH_CPU_CHECK"], "UNKNOWN")
        self.assertEqual(result["summary"]["total_findings"], 8)
        self.assertEqual(result["summary"]["confirmed"], 3)
        self.assertEqual(result["summary"]["suspected"], 2)

    def test_accept_only_is_pass(self) -> None:
        logs = [row for row in _load_flow_logs() if row.get("action") == "ACCEPT" and row.get("dst_port") == 5432]
        ec2, rds, indexed = _indexed_with_logs(logs)
        check = analyzer.check_vpc_flow_logs(ec2, rds, indexed)
        finding = analyzer.build_flow_logs_finding(ec2, rds, check)
        self.assertEqual(check["status"], "PASS")
        self.assertEqual(check["summary"], "ACCEPT")
        self.assertEqual(finding["status"], "PASS")

    def test_reject_only_is_fail(self) -> None:
        logs = [row for row in _load_flow_logs() if row.get("action") == "REJECT"]
        ec2, rds, indexed = _indexed_with_logs(logs)
        check = analyzer.check_vpc_flow_logs(ec2, rds, indexed)
        self.assertEqual(check["status"], "FAIL")
        self.assertEqual(check["summary"], "REJECT")

    def test_no_matching_rows_is_unknown(self) -> None:
        ec2, rds, indexed = _indexed_with_logs([])
        check = analyzer.check_vpc_flow_logs(ec2, rds, indexed)
        self.assertEqual(check["status"], "UNKNOWN")
        self.assertEqual(check["summary"], "NO_MATCH")

    def test_missing_ec2_private_ip_is_unknown(self) -> None:
        ec2, rds, indexed = _indexed_with_logs()
        ec2 = copy.deepcopy(ec2)
        ec2["private_ip"] = None
        check = analyzer.check_vpc_flow_logs(ec2, rds, indexed)
        self.assertEqual(check["status"], "UNKNOWN")
        self.assertTrue(any("private_ip" in item for item in check["missing_information"]))

    def test_missing_rds_private_ip_is_unknown(self) -> None:
        ec2, rds, indexed = _indexed_with_logs()
        rds = copy.deepcopy(rds)
        rds["private_ip"] = None
        check = analyzer.check_vpc_flow_logs(ec2, rds, indexed)
        self.assertEqual(check["status"], "UNKNOWN")

    def test_wrong_destination_port_excluded(self) -> None:
        logs = copy.deepcopy(_load_flow_logs())
        for row in logs:
            if row.get("dst_port") == 5432:
                row["dst_port"] = 3306
        ec2, rds, indexed = _indexed_with_logs(logs)
        selection = analyzer.find_ec2_rds_flow_logs(ec2, rds, indexed["flow_logs"])
        self.assertEqual(selection["records"], [])

    def test_wrong_protocol_excluded(self) -> None:
        logs = copy.deepcopy(_load_flow_logs())
        for row in logs:
            if row.get("dst_port") == 5432:
                row["protocol"] = "17"
        ec2, rds, indexed = _indexed_with_logs(logs)
        selection = analyzer.find_ec2_rds_flow_logs(ec2, rds, indexed["flow_logs"])
        self.assertEqual(selection["records"], [])

    def test_reverse_direction_selected(self) -> None:
        logs = _load_flow_logs() + [
            {
                "interface_id": "eni-reverse",
                "src_addr": "10.0.21.45",
                "dst_addr": "10.0.11.24",
                "src_port": 5432,
                "dst_port": 49152,
                "protocol": "6",
                "action": "ACCEPT",
                "log_status": "OK",
            }
        ]
        ec2, rds, indexed = _indexed_with_logs(logs)
        selection = analyzer.find_ec2_rds_flow_logs(ec2, rds, indexed["flow_logs"])
        self.assertEqual(len(selection["reverse"]), 1)
        self.assertEqual(selection["reverse"][0]["src_addr"], "10.0.21.45")

    def test_nodata_is_unknown(self) -> None:
        logs = [
            {
                "src_addr": "10.0.11.24",
                "dst_addr": "10.0.21.45",
                "dst_port": 5432,
                "protocol": "6",
                "action": "",
                "log_status": "NODATA",
            }
        ]
        ec2, rds, indexed = _indexed_with_logs(logs)
        check = analyzer.check_vpc_flow_logs(ec2, rds, indexed)
        self.assertEqual(check["status"], "UNKNOWN")
        self.assertEqual(check["summary"], "NODATA")

    def test_skipdata_is_unknown(self) -> None:
        logs = [
            {
                "src_addr": "10.0.11.24",
                "dst_addr": "10.0.21.45",
                "dst_port": 5432,
                "protocol": "6",
                "action": "",
                "log_status": "SKIPDATA",
            }
        ]
        ec2, rds, indexed = _indexed_with_logs(logs)
        check = analyzer.check_vpc_flow_logs(ec2, rds, indexed)
        self.assertEqual(check["status"], "UNKNOWN")
        self.assertEqual(check["summary"], "SKIPDATA")

    def test_mixed_accept_and_reject_is_fail(self) -> None:
        ec2, rds, indexed = _indexed_with_logs()
        check = analyzer.check_vpc_flow_logs(ec2, rds, indexed)
        finding = analyzer.build_flow_logs_finding(ec2, rds, check)
        self.assertEqual(check["status"], "FAIL")
        self.assertEqual(check["summary"], "MIXED")
        self.assertEqual(check["accept_count"], 1)
        self.assertEqual(check["reject_count"], 1)
        self.assertEqual(finding["status"], "FAIL")
        self.assertEqual(finding["scenario_id"], "EC2_TO_RDS_FLOW_LOG_CHECK")


if __name__ == "__main__":
    unittest.main()
