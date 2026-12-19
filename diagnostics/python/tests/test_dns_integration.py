"""DNS finding + analyze_snapshot integration tests."""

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

def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _load_inventory() -> dict:
    return _load_json(SAMPLE_DIR / "sample_aws_inventory.json")


def _load_dns_lookups() -> list[dict]:
    return list(_load_json(SAMPLE_DIR / "sample_dns_lookups.json").get("lookups") or [])


def _fixture_lookups(name: str) -> list[dict]:
    return list(_load_json(FIXTURES_DIR / name).get("lookups") or [])


def _snapshot_with_dns(lookups: list[dict] | None = None) -> dict:
    snapshot = dict(_load_inventory())
    snapshot["dns_lookups"] = list(lookups if lookups is not None else _load_dns_lookups())
    return snapshot


def _full_sample_snapshot() -> dict:
    """Inventory + Flow Logs + DNS lookups (collector-equivalent sample)."""
    snapshot = dict(_load_inventory())
    snapshot["source_mode"] = "sample"
    snapshot["flow_logs"] = list(
        _load_json(SAMPLE_DIR / "sample_vpc_flow_logs.json").get("records") or []
    )
    snapshot["dns_lookups"] = _load_dns_lookups()
    return snapshot


class DnsFindingBuilderTests(unittest.TestCase):
    def test_pass_finding(self) -> None:
        snapshot = _snapshot_with_dns()
        indexed = analyzer.index_snapshot(snapshot)
        pairs, _ = analyzer.identify_ec2_and_rds_targets(indexed)
        ec2, rds = pairs[0]
        check = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        finding = analyzer.build_dns_finding(ec2, rds, check)
        self.assertEqual(finding["scenario_id"], "EC2_TO_RDS_DNS_CHECK")
        self.assertEqual(finding["status"], "PASS")
        self.assertEqual(finding["severity"], "INFO")
        self.assertTrue(finding["evidence"])

    def test_fail_finding_from_resolution(self) -> None:
        snapshot = _snapshot_with_dns(_fixture_lookups("failed_lookup.json"))
        indexed = analyzer.index_snapshot(snapshot)
        pairs, _ = analyzer.identify_ec2_and_rds_targets(indexed)
        ec2, rds = pairs[0]
        check = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        finding = analyzer.build_dns_finding(ec2, rds, check)
        self.assertEqual(check["status"], "FAIL")
        self.assertEqual(finding["status"], "FAIL")
        self.assertEqual(finding["severity"], "HIGH")
        self.assertTrue(any("[FAIL]" in line or "FAIL" in line for line in finding["evidence"]))

    def test_fail_finding_from_vpc_dns(self) -> None:
        snapshot = _snapshot_with_dns()
        indexed = analyzer.index_snapshot(snapshot)
        pairs, _ = analyzer.identify_ec2_and_rds_targets(indexed)
        ec2, rds = pairs[0]
        indexed = copy.deepcopy(indexed)
        indexed["vpcs_by_id"]["vpc-0a1b2c3d4e5f00001"]["enable_dns_support"] = False
        check = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        finding = analyzer.build_dns_finding(ec2, rds, check)
        self.assertEqual(finding["status"], "FAIL")

    def test_unknown_finding_missing_evidence(self) -> None:
        snapshot = _snapshot_with_dns([])
        indexed = analyzer.index_snapshot(snapshot)
        pairs, _ = analyzer.identify_ec2_and_rds_targets(indexed)
        ec2, rds = pairs[0]
        check = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        finding = analyzer.build_dns_finding(ec2, rds, check)
        self.assertEqual(finding["status"], "UNKNOWN")
        self.assertEqual(finding["severity"], "LOW")
        self.assertTrue(finding["missing_information"])

    def test_unexpected_ip_finding_is_unknown(self) -> None:
        snapshot = _snapshot_with_dns(_fixture_lookups("unexpected_ip_lookup.json"))
        indexed = analyzer.index_snapshot(snapshot)
        pairs, _ = analyzer.identify_ec2_and_rds_targets(indexed)
        ec2, rds = pairs[0]
        check = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        finding = analyzer.build_dns_finding(ec2, rds, check)
        self.assertEqual(finding["status"], "UNKNOWN")
        self.assertTrue(any("differ from reference" in line for line in finding["evidence"]))


class DnsAnalyzeSnapshotIntegrationTests(unittest.TestCase):
    def test_inventory_only_dns_is_unknown(self) -> None:
        result = analyzer.analyze_snapshot(_load_inventory())
        by_id = {f["scenario_id"]: f for f in result["findings"]}
        self.assertIn("EC2_TO_RDS_DNS_CHECK", by_id)
        self.assertEqual(by_id["EC2_TO_RDS_DNS_CHECK"]["status"], "UNKNOWN")
        self.assertEqual(result["summary"]["total_findings"], 8)
        self.assertGreaterEqual(result["summary"]["suspected"], 2)

    def test_sample_dns_lookups_integrated_pass(self) -> None:
        result = analyzer.analyze_snapshot(_snapshot_with_dns())
        by_id = {f["scenario_id"]: f["status"] for f in result["findings"]}
        self.assertEqual(by_id["EC2_TO_RDS_VPC_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_PRIVATE_IP_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_SECURITY_GROUP_CHECK"], "FAIL")
        self.assertEqual(by_id["EC2_TO_RDS_NACL_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_FLOW_LOG_CHECK"], "UNKNOWN")
        self.assertEqual(by_id["EC2_TO_RDS_DNS_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_CONNECTIVITY"], "FAIL")
        self.assertEqual(by_id["EC2_HIGH_CPU_CHECK"], "UNKNOWN")
        self.assertEqual(result["summary"]["total_findings"], 8)
        self.assertEqual(result["summary"]["confirmed"], 2)

    def test_failed_lookup_integrated_fail(self) -> None:
        result = analyzer.analyze_snapshot(
            _snapshot_with_dns(_fixture_lookups("failed_lookup.json"))
        )
        dns = next(f for f in result["findings"] if f["scenario_id"] == "EC2_TO_RDS_DNS_CHECK")
        self.assertEqual(dns["status"], "FAIL")
        # SG FAIL + DNS FAIL + combined FAIL
        self.assertEqual(result["summary"]["confirmed"], 3)

    def test_full_sample_snapshot_includes_dns_pass(self) -> None:
        result = analyzer.analyze_snapshot(_full_sample_snapshot())
        by_id = {f["scenario_id"]: f["status"] for f in result["findings"]}
        self.assertEqual(by_id["EC2_TO_RDS_DNS_CHECK"], "PASS")
        self.assertEqual(by_id["EC2_TO_RDS_FLOW_LOG_CHECK"], "FAIL")
        self.assertEqual(by_id["EC2_TO_RDS_SECURITY_GROUP_CHECK"], "FAIL")
        self.assertEqual(by_id["EC2_TO_RDS_CONNECTIVITY"], "FAIL")
        self.assertEqual(by_id["EC2_HIGH_CPU_CHECK"], "UNKNOWN")
        self.assertEqual(result["summary"]["total_findings"], 8)
        self.assertEqual(result["summary"]["confirmed"], 3)
        self.assertEqual(result["summary"]["suspected"], 1)


if __name__ == "__main__":
    unittest.main()
