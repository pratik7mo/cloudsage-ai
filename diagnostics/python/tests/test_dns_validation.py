"""Step 1 — Complete DNS diagnostic validation scenarios."""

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


def _fixture_lookups(name: str) -> list[dict]:
    return list(_load_json(FIXTURES_DIR / name).get("lookups") or [])


def _pair_indexed(dns_lookups: list[dict] | None = None) -> tuple[dict, dict, dict]:
    inventory = _load_json(SAMPLE_DIR / "sample_aws_inventory.json")
    if dns_lookups is None:
        dns_lookups = list(
            _load_json(SAMPLE_DIR / "sample_dns_lookups.json").get("lookups") or []
        )
    snapshot = dict(inventory)
    snapshot["dns_lookups"] = dns_lookups
    indexed = analyzer.index_snapshot(snapshot)
    pairs, _ = analyzer.identify_ec2_and_rds_targets(indexed)
    return pairs[0][0], pairs[0][1], indexed


class DnsValidationScenarioTests(unittest.TestCase):
    def test_1_correct_rds_hostname_pass(self) -> None:
        ec2, rds, indexed = _pair_indexed()
        result = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        finding = analyzer.build_dns_finding(ec2, rds, result)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["endpoint_data"]["status"], "PASS")
        self.assertEqual(result["resolution"]["status"], "PASS")
        self.assertEqual(finding["status"], "PASS")

    def test_2_incorrect_rds_hostname_fail(self) -> None:
        ec2, rds, indexed = _pair_indexed()
        rds = copy.deepcopy(rds)
        rds["endpoint"] = "10.0.21.45"  # IP-only is not a usable RDS DNS hostname
        result = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        self.assertEqual(result["endpoint_data"]["status"], "FAIL")
        self.assertEqual(result["status"], "FAIL")

    def test_3_vpc_dns_support_disabled_fail(self) -> None:
        ec2, rds, indexed = _pair_indexed()
        indexed = copy.deepcopy(indexed)
        indexed["vpcs_by_id"]["vpc-0a1b2c3d4e5f00001"]["enable_dns_support"] = False
        result = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        self.assertEqual(result["vpc_dns"]["status"], "FAIL")
        self.assertEqual(result["status"], "FAIL")

    def test_4_vpc_dns_hostnames_disabled_fail(self) -> None:
        ec2, rds, indexed = _pair_indexed()
        indexed = copy.deepcopy(indexed)
        indexed["vpcs_by_id"]["vpc-0a1b2c3d4e5f00001"]["enable_dns_hostnames"] = False
        result = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        finding = analyzer.build_dns_finding(ec2, rds, result)
        self.assertEqual(result["vpc_dns"]["status"], "FAIL")
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(finding["status"], "FAIL")

    def test_5_dns_resolution_evidence_missing_unknown(self) -> None:
        ec2, rds, indexed = _pair_indexed([])
        result = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        self.assertEqual(result["vpc_dns"]["status"], "PASS")
        self.assertEqual(result["endpoint_data"]["status"], "PASS")
        self.assertEqual(result["resolution"]["status"], "UNKNOWN")
        self.assertEqual(result["status"], "UNKNOWN")

    def test_6_dns_response_invalid_fail(self) -> None:
        ec2, rds, indexed = _pair_indexed(_fixture_lookups("invalid_response_lookup.json"))
        result = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        self.assertEqual(result["resolution"]["status"], "FAIL")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(
            any("invalid" in line.lower() for line in result["resolution"]["evidence"])
        )

    def test_inventory_dns_flags_distinct_from_resolution_evidence(self) -> None:
        """Inventory VPC DNS flags can PASS while runtime/offline resolution is UNKNOWN."""
        ec2, rds, indexed = _pair_indexed([])
        vpc = analyzer.check_vpc_dns_settings(ec2, rds, indexed)
        endpoint = analyzer.check_rds_endpoint_data(ec2, rds, indexed)
        resolution = analyzer.check_rds_endpoint_resolution(ec2, rds, indexed)
        self.assertEqual(vpc["status"], "PASS")
        self.assertEqual(endpoint["status"], "PASS")
        self.assertEqual(resolution["status"], "UNKNOWN")
        self.assertTrue(
            any("do not prove" in c.lower() for c in vpc["caveats"])
        )
        self.assertTrue(
            any("not a live query" in c.lower() for c in resolution["caveats"])
        )

    def test_resolution_fail_even_when_inventory_dns_flags_pass(self) -> None:
        ec2, rds, indexed = _pair_indexed(_fixture_lookups("failed_lookup.json"))
        result = analyzer.check_ec2_rds_dns(ec2, rds, indexed)
        self.assertEqual(result["vpc_dns"]["status"], "PASS")
        self.assertEqual(result["endpoint_data"]["status"], "PASS")
        self.assertEqual(result["resolution"]["status"], "FAIL")
        self.assertEqual(result["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
