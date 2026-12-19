"""Steps 3–6 — DNS diagnostic check unit tests."""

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

RDS_ENDPOINT = "cloudsage-prod-db.c1example23.ap-south-1.rds.amazonaws.com"
RDS_PRIVATE_IP = "10.0.21.45"


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _sample_pair_indexed(dns_lookups: list[dict] | None = None) -> tuple[dict, dict, dict]:
    inventory = _load_json(SAMPLE_DIR / "sample_aws_inventory.json")
    if dns_lookups is None:
        dns_lookups = list(_load_json(SAMPLE_DIR / "sample_dns_lookups.json").get("lookups") or [])
    snapshot = dict(inventory)
    snapshot["dns_lookups"] = dns_lookups
    indexed = analyzer.index_snapshot(snapshot)
    pairs, _ = analyzer.identify_ec2_and_rds_targets(indexed)
    return pairs[0][0], pairs[0][1], indexed


def _fixture_lookups(name: str) -> list[dict]:
    return list(_load_json(FIXTURES_DIR / name).get("lookups") or [])


class CheckVpcDnsSettingsTests(unittest.TestCase):
    def test_sample_pass(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed()
        result = analyzer.check_vpc_dns_settings(ec2, rds, indexed)
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result["enable_dns_support"])
        self.assertTrue(result["enable_dns_hostnames"])
        self.assertTrue(any("do not prove" in c.lower() for c in result["caveats"]))

    def test_dns_support_false_fail(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed()
        indexed = copy.deepcopy(indexed)
        indexed["vpcs_by_id"]["vpc-0a1b2c3d4e5f00001"]["enable_dns_support"] = False
        result = analyzer.check_vpc_dns_settings(ec2, rds, indexed)
        self.assertEqual(result["status"], "FAIL")

    def test_dns_hostnames_false_fail(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed()
        indexed = copy.deepcopy(indexed)
        indexed["vpcs_by_id"]["vpc-0a1b2c3d4e5f00001"]["enable_dns_hostnames"] = False
        result = analyzer.check_vpc_dns_settings(ec2, rds, indexed)
        self.assertEqual(result["status"], "FAIL")

    def test_missing_vpc_unknown(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed()
        indexed = copy.deepcopy(indexed)
        indexed["vpcs_by_id"] = {}
        result = analyzer.check_vpc_dns_settings(ec2, rds, indexed)
        self.assertEqual(result["status"], "UNKNOWN")

    def test_missing_flag_unknown(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed()
        indexed = copy.deepcopy(indexed)
        del indexed["vpcs_by_id"]["vpc-0a1b2c3d4e5f00001"]["enable_dns_hostnames"]
        result = analyzer.check_vpc_dns_settings(ec2, rds, indexed)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertTrue(result["missing_information"])


class CheckRdsEndpointDataTests(unittest.TestCase):
    def test_sample_pass(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed()
        result = analyzer.check_rds_endpoint_data(ec2, rds, indexed)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["endpoint"], RDS_ENDPOINT)

    def test_missing_endpoint_field_unknown(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed()
        rds = copy.deepcopy(rds)
        del rds["endpoint"]
        result = analyzer.check_rds_endpoint_data(ec2, rds, indexed)
        self.assertEqual(result["status"], "UNKNOWN")

    def test_blank_endpoint_fail(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed()
        rds = copy.deepcopy(rds)
        rds["endpoint"] = "   "
        result = analyzer.check_rds_endpoint_data(ec2, rds, indexed)
        self.assertEqual(result["status"], "FAIL")

    def test_ip_only_endpoint_fail(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed()
        rds = copy.deepcopy(rds)
        rds["endpoint"] = "10.0.21.45"
        result = analyzer.check_rds_endpoint_data(ec2, rds, indexed)
        self.assertEqual(result["status"], "FAIL")

    def test_missing_db_instance_id_unknown(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed()
        rds = copy.deepcopy(rds)
        rds["db_instance_id"] = ""
        result = analyzer.check_rds_endpoint_data(ec2, rds, indexed)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["endpoint"], RDS_ENDPOINT)


class CheckRdsEndpointResolutionTests(unittest.TestCase):
    def test_success(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed(_fixture_lookups("success_lookup.json"))
        result = analyzer.check_rds_endpoint_resolution(ec2, rds, indexed)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["resolved_ips"], [RDS_PRIVATE_IP])

    def test_failure(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed(_fixture_lookups("failed_lookup.json"))
        result = analyzer.check_rds_endpoint_resolution(ec2, rds, indexed)
        self.assertEqual(result["status"], "FAIL")

    def test_unexpected_ip_is_unknown_not_fail(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed(_fixture_lookups("unexpected_ip_lookup.json"))
        result = analyzer.check_rds_endpoint_resolution(ec2, rds, indexed)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertIn("10.0.99.10", result["resolved_ips"])
        self.assertTrue(any("differ from reference" in line for line in result["evidence"]))

    def test_missing_evidence_unknown(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed(_fixture_lookups("missing_evidence.json"))
        result = analyzer.check_rds_endpoint_resolution(ec2, rds, indexed)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertTrue(result["missing_information"])


class CheckEc2RdsDnsCombinedTests(unittest.TestCase):
    def test_sample_combined_pass(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed()
        result = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["vpc_dns"]["status"], "PASS")
        self.assertEqual(result["endpoint_data"]["status"], "PASS")
        self.assertEqual(result["resolution"]["status"], "PASS")

    def test_vpc_fail_makes_combined_fail(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed()
        indexed = copy.deepcopy(indexed)
        indexed["vpcs_by_id"]["vpc-0a1b2c3d4e5f00001"]["enable_dns_support"] = False
        result = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        self.assertEqual(result["status"], "FAIL")

    def test_resolution_fail_makes_combined_fail(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed(_fixture_lookups("failed_lookup.json"))
        result = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        self.assertEqual(result["status"], "FAIL")

    def test_missing_resolution_makes_combined_unknown(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed([])
        result = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["vpc_dns"]["status"], "PASS")
        self.assertEqual(result["endpoint_data"]["status"], "PASS")
        self.assertEqual(result["resolution"]["status"], "UNKNOWN")

    def test_unexpected_ip_makes_combined_unknown(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed(_fixture_lookups("unexpected_ip_lookup.json"))
        result = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        self.assertEqual(result["status"], "UNKNOWN")

    def test_build_dns_finding_pass_shape(self) -> None:
        ec2, rds, indexed = _sample_pair_indexed()
        check = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        finding = analyzer.build_dns_finding(ec2, rds, check)
        self.assertEqual(check["status"], "PASS")
        self.assertEqual(finding["scenario_id"], "EC2_TO_RDS_DNS_CHECK")
        self.assertEqual(finding["status"], "PASS")
        self.assertEqual(finding["severity"], "INFO")
        self.assertIn("recommended_fix", finding)


if __name__ == "__main__":
    unittest.main()
