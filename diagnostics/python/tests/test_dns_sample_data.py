"""Step 2 — offline DNS sample data and fixture checks."""

from __future__ import annotations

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


class DnsSampleDataTests(unittest.TestCase):
    def test_inventory_vpc_dns_flags_present(self) -> None:
        inventory = json.loads((SAMPLE_DIR / "sample_aws_inventory.json").read_text(encoding="utf-8"))
        vpc = inventory["resources"]["vpcs"][0]
        self.assertTrue(vpc["enable_dns_support"])
        self.assertTrue(vpc["enable_dns_hostnames"])

    def test_inventory_rds_endpoint_and_private_ip(self) -> None:
        inventory = json.loads((SAMPLE_DIR / "sample_aws_inventory.json").read_text(encoding="utf-8"))
        rds = inventory["resources"]["rds_instances"][0]
        self.assertEqual(rds["endpoint"], RDS_ENDPOINT)
        self.assertEqual(rds["private_ip"], RDS_PRIVATE_IP)

    def test_sample_dns_lookups_success_matches_rds(self) -> None:
        payload = json.loads((SAMPLE_DIR / "sample_dns_lookups.json").read_text(encoding="utf-8"))
        self.assertEqual(len(payload["lookups"]), 1)
        lookup = payload["lookups"][0]
        self.assertEqual(lookup["query_name"], RDS_ENDPOINT)
        self.assertEqual(lookup["status"], "SUCCESS")
        self.assertEqual(lookup["resolved_ips"], [RDS_PRIVATE_IP])
        self.assertEqual(lookup["expected_ip"], RDS_PRIVATE_IP)

    def test_dns_fixtures_cover_required_scenarios(self) -> None:
        success = json.loads((FIXTURES_DIR / "success_lookup.json").read_text(encoding="utf-8"))
        failed = json.loads((FIXTURES_DIR / "failed_lookup.json").read_text(encoding="utf-8"))
        unexpected = json.loads((FIXTURES_DIR / "unexpected_ip_lookup.json").read_text(encoding="utf-8"))
        missing = json.loads((FIXTURES_DIR / "missing_evidence.json").read_text(encoding="utf-8"))

        self.assertEqual(success["lookups"][0]["resolved_ips"], [RDS_PRIVATE_IP])
        self.assertEqual(failed["lookups"][0]["status"], "FAIL")
        self.assertEqual(failed["lookups"][0]["resolved_ips"], [])
        self.assertEqual(unexpected["lookups"][0]["resolved_ips"], ["10.0.99.10"])
        self.assertNotEqual(unexpected["lookups"][0]["resolved_ips"][0], RDS_PRIVATE_IP)
        self.assertEqual(missing["lookups"], [])

    def test_index_snapshot_exposes_dns_lookups(self) -> None:
        inventory = json.loads((SAMPLE_DIR / "sample_aws_inventory.json").read_text(encoding="utf-8"))
        dns = json.loads((SAMPLE_DIR / "sample_dns_lookups.json").read_text(encoding="utf-8"))
        snapshot = dict(inventory)
        snapshot["dns_lookups"] = list(dns.get("lookups") or [])
        indexed = analyzer.index_snapshot(snapshot)
        self.assertEqual(len(indexed["dns_lookups"]), 1)
        self.assertEqual(indexed["dns_lookups"][0]["query_name"], RDS_ENDPOINT)
        vpc = indexed["vpcs_by_id"]["vpc-0a1b2c3d4e5f00001"]
        self.assertTrue(vpc["enable_dns_support"])
        self.assertTrue(vpc["enable_dns_hostnames"])


if __name__ == "__main__":
    unittest.main()
