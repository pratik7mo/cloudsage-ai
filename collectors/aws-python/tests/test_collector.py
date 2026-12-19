"""Tests verifying normalized schema parity between sample and live collector modes."""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

from src.live_collector import collect_live_snapshot
from src.main import collect_snapshot


class _FakePaginator:
    def __init__(self, pages: list[dict]):
        self._pages = pages

    def paginate(self):
        return self._pages


class _FakeSTS:
    def get_caller_identity(self):
        return {"Account": "111122223333"}


class _FakeEC2:
    def get_paginator(self, operation: str):
        mapping = {
            "describe_vpcs": [
                {
                    "Vpcs": [
                        {
                            "VpcId": "vpc-0a1b2c3d4e5f00001",
                            "CidrBlock": "10.0.0.0/16",
                            "State": "available",
                            "IsDefault": False,
                            "Tags": [{"Key": "Name", "Value": "cloudsage-prod-vpc"}],
                        }
                    ]
                }
            ],
            "describe_internet_gateways": [
                {
                    "InternetGateways": [
                        {
                            "InternetGatewayId": "igw-0a1b2c3d4e5f00010",
                            "Attachments": [{"VpcId": "vpc-0a1b2c3d4e5f00001"}],
                        }
                    ]
                }
            ],
            "describe_route_tables": [
                {
                    "RouteTables": [
                        {
                            "RouteTableId": "rtb-0a1b2c3d4e5f00201",
                            "VpcId": "vpc-0a1b2c3d4e5f00001",
                            "Routes": [
                                {"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "State": "active"}
                            ],
                            "Associations": [
                                {
                                    "RouteTableAssociationId": "rtbassoc-1",
                                    "SubnetId": "subnet-0a1b2c3d4e5f00101",
                                    "Main": False,
                                }
                            ],
                            "Tags": [{"Key": "Name", "Value": "cloudsage-public-rtb"}],
                        }
                    ]
                }
            ],
            "describe_subnets": [
                {
                    "Subnets": [
                        {
                            "SubnetId": "subnet-0a1b2c3d4e5f00101",
                            "VpcId": "vpc-0a1b2c3d4e5f00001",
                            "CidrBlock": "10.0.1.0/24",
                            "AvailabilityZone": "ap-south-1a",
                            "MapPublicIpOnLaunch": True,
                            "State": "available",
                            "Tags": [{"Key": "Name", "Value": "cloudsage-public-subnet-1a"}],
                        }
                    ]
                }
            ],
            "describe_security_groups": [
                {
                    "SecurityGroups": [
                        {
                            "GroupId": "sg-0a1b2c3d4e5f00402",
                            "GroupName": "cloudsage-db-sg",
                            "VpcId": "vpc-0a1b2c3d4e5f00001",
                            "Description": "RDS SG",
                            "IpPermissions": [
                                {
                                    "IpProtocol": "tcp",
                                    "FromPort": 5432,
                                    "ToPort": 5432,
                                    "IpRanges": [{"CidrIp": "10.0.99.0/24", "Description": "Legacy"}],
                                }
                            ],
                            "IpPermissionsEgress": [],
                        }
                    ]
                }
            ],
            "describe_network_acls": [
                {
                    "NetworkAcls": [
                        {
                            "NetworkAclId": "acl-0a1b2c3d4e5f00601",
                            "VpcId": "vpc-0a1b2c3d4e5f00001",
                            "IsDefault": False,
                            "Associations": [{"SubnetId": "subnet-0a1b2c3d4e5f00101"}],
                            "Entries": [
                                {
                                    "RuleNumber": 100,
                                    "Protocol": "6",
                                    "PortRange": {"From": 443, "To": 443},
                                    "CidrBlock": "0.0.0.0/0",
                                    "RuleAction": "allow",
                                    "Egress": False,
                                }
                            ],
                            "Tags": [{"Key": "Name", "Value": "cloudsage-public-nacl"}],
                        }
                    ]
                }
            ],
            "describe_instances": [
                {
                    "Reservations": [
                        {
                            "Instances": [
                                {
                                    "InstanceId": "i-0a1b2c3d4e5f00501",
                                    "InstanceType": "t3.medium",
                                    "State": {"Name": "running"},
                                    "VpcId": "vpc-0a1b2c3d4e5f00001",
                                    "SubnetId": "subnet-0a1b2c3d4e5f00102",
                                    "Placement": {"AvailabilityZone": "ap-south-1a"},
                                    "PrivateIpAddress": "10.0.11.24",
                                    "SecurityGroups": [{"GroupId": "sg-0a1b2c3d4e5f00401"}],
                                    "Tags": [{"Key": "Name", "Value": "cloudsage-app-server-1"}],
                                }
                            ]
                        }
                    ]
                }
            ],
        }
        return _FakePaginator(mapping[operation])

    def describe_vpc_attribute(self, VpcId: str, Attribute: str):
        key = "EnableDnsSupport" if Attribute == "enableDnsSupport" else "EnableDnsHostnames"
        return {key: {"Value": True}}


class _FakeRDS:
    def get_paginator(self, operation: str):
        return _FakePaginator(
            [
                {
                    "DBInstances": [
                        {
                            "DBInstanceIdentifier": "cloudsage-prod-db",
                            "Engine": "postgres",
                            "EngineVersion": "16.4",
                            "DBInstanceClass": "db.t3.small",
                            "DBInstanceStatus": "available",
                            "DBSubnetGroup": {
                                "DBSubnetGroupName": "cloudsage-db-subnet-group",
                                "VpcId": "vpc-0a1b2c3d4e5f00001",
                                "Subnets": [{"SubnetIdentifier": "subnet-0a1b2c3d4e5f00103"}],
                            },
                            "AvailabilityZone": "ap-south-1b",
                            "Endpoint": {"Address": "db.example.local", "Port": 5432},
                            "PubliclyAccessible": False,
                            "MultiAZ": False,
                            "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-0a1b2c3d4e5f00402"}],
                            "TagList": [{"Key": "Environment", "Value": "prod"}],
                        }
                    ]
                }
            ]
        )


class _FakeCloudWatch:
    def get_paginator(self, operation: str):
        return _FakePaginator(
            [
                {
                    "MetricAlarms": [
                        {
                            "AlarmName": "HighCPU-cloudsage-app-server-1",
                            "Namespace": "AWS/EC2",
                            "MetricName": "CPUUtilization",
                            "Dimensions": [{"Name": "InstanceId", "Value": "i-0a1b2c3d4e5f00501"}],
                            "StateValue": "ALARM",
                            "Threshold": 85.0,
                            "StateReason": "Threshold crossed",
                            "StateUpdatedTimestamp": datetime(2026, 12, 15, 5, 47, tzinfo=timezone.utc),
                        }
                    ]
                }
            ]
        )


class _FakeLogs:
    def filter_log_events(self, **kwargs):
        return {
            "events": [
                {
                    "message": (
                        "2 111122223333 eni-0a1b2c3d4e5f00702 10.0.11.24 10.0.21.45 "
                        "49152 5432 6 6 360 1765777500 1765777560 REJECT OK"
                    )
                }
            ]
        }


class _FakeSession:
    def client(self, service: str, **kwargs):
        return {
            "sts": _FakeSTS(),
            "ec2": _FakeEC2(),
            "rds": _FakeRDS(),
            "cloudwatch": _FakeCloudWatch(),
            "logs": _FakeLogs(),
        }[service]


class CollectorTests(unittest.TestCase):
    def test_sample_json_files_are_valid(self):
        sample_dir = Path(__file__).resolve().parents[3] / "sample-data"
        for filename in (
            "sample_aws_inventory.json",
            "sample_cloudwatch_alerts.json",
            "sample_vpc_flow_logs.json",
            "sample_dns_lookups.json",
        ):
            payload = json.loads((sample_dir / filename).read_text(encoding="utf-8"))
            self.assertIsInstance(payload, dict)

    def test_sample_snapshot_contains_expected_resources(self):
        snapshot = collect_snapshot(use_sample_data=True)
        self.assertEqual(snapshot["source_mode"], "sample")
        self.assertEqual(snapshot["region"], "ap-south-1")
        resources = snapshot["resources"]
        self.assertEqual(len(resources["vpcs"]), 1)
        self.assertEqual(resources["vpcs"][0]["enable_dns_support"], True)
        self.assertEqual(resources["vpcs"][0]["enable_dns_hostnames"], True)
        self.assertEqual(len(resources["subnets"]), 3)
        self.assertEqual(len(resources["route_tables"]), 3)
        self.assertEqual(len(resources["security_groups"]), 2)
        self.assertEqual(len(resources["network_acls"]), 3)
        self.assertEqual(len(resources["ec2_instances"]), 1)
        self.assertEqual(len(resources["rds_instances"]), 1)
        self.assertEqual(
            resources["rds_instances"][0]["endpoint"],
            "cloudsage-prod-db.c1example23.ap-south-1.rds.amazonaws.com",
        )
        self.assertEqual(resources["rds_instances"][0]["private_ip"], "10.0.21.45")
        self.assertEqual(len(snapshot["alerts"]), 3)
        self.assertEqual(len(snapshot["flow_logs"]), 3)
        self.assertEqual(len(snapshot["dns_lookups"]), 1)
        lookup = snapshot["dns_lookups"][0]
        self.assertEqual(
            lookup["query_name"],
            "cloudsage-prod-db.c1example23.ap-south-1.rds.amazonaws.com",
        )
        self.assertEqual(lookup["status"], "SUCCESS")
        self.assertEqual(lookup["resolved_ips"], ["10.0.21.45"])
        self.assertEqual(lookup["expected_ip"], "10.0.21.45")

    def test_sample_and_live_modes_share_normalized_schema(self):
        sample = collect_snapshot(use_sample_data=True)
        live = collect_live_snapshot(
            region="ap-south-1",
            flow_log_group_name="/aws/vpc/cloudsage-prod-flowlogs",
            session=_FakeSession(),
        )

        self.assertEqual(set(sample.keys()), set(live.keys()))
        self.assertEqual(set(sample["resources"].keys()), set(live["resources"].keys()))
        self.assertIn("dns_lookups", sample)
        self.assertIn("dns_lookups", live)
        self.assertEqual(live["dns_lookups"], [])

        for category in sample["resources"]:
            self.assertEqual(
                set(sample["resources"][category][0].keys()),
                set(live["resources"][category][0].keys()),
                msg=f"Schema mismatch in resource category: {category}",
            )

        self.assertEqual(set(sample["alerts"][0].keys()), set(live["alerts"][0].keys()))
        self.assertEqual(set(sample["flow_logs"][0].keys()), set(live["flow_logs"][0].keys()))
        self.assertEqual(live["flow_logs"][0]["action"], "REJECT")
        self.assertEqual(live["flow_logs"][0]["dst_port"], 5432)

    def test_dns_lookup_fixtures_are_valid(self):
        fixtures_dir = (
            Path(__file__).resolve().parents[3]
            / "diagnostics"
            / "python"
            / "tests"
            / "fixtures"
            / "dns"
        )
        expected = {
            "success_lookup.json": 1,
            "failed_lookup.json": 1,
            "unexpected_ip_lookup.json": 1,
            "missing_evidence.json": 0,
        }
        for name, count in expected.items():
            payload = json.loads((fixtures_dir / name).read_text(encoding="utf-8"))
            self.assertIsInstance(payload.get("lookups"), list)
            self.assertEqual(len(payload["lookups"]), count)


if __name__ == "__main__":
    unittest.main()
