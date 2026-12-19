"""Offline sample-data collector producing normalized CloudSage AI snapshots."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .normalizer import (
    build_snapshot,
    normalize_alarm,
    normalize_dns_lookup,
    normalize_ec2_instance,
    normalize_flow_log_record,
    normalize_network_acl,
    normalize_rds_instance,
    normalize_route_table,
    normalize_security_group,
    normalize_subnet,
    normalize_vpc,
)


def _default_sample_dir() -> Path:
    return Path(__file__).resolve().parents[3] / "sample-data"


def _read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def collect_sample_snapshot(sample_dir: Path | None = None) -> dict[str, Any]:
    """Load sample JSON files and return a normalized CloudSage snapshot."""
    base_dir = sample_dir or _default_sample_dir()
    inventory = _read_json(base_dir / "sample_aws_inventory.json")
    alerts_payload = _read_json(base_dir / "sample_cloudwatch_alerts.json")
    flow_logs_payload = _read_json(base_dir / "sample_vpc_flow_logs.json")
    dns_payload = _read_json(base_dir / "sample_dns_lookups.json")

    raw_resources = inventory.get("resources", {})

    return build_snapshot(
        source_mode="sample",
        account_id=str(inventory.get("account_id", "")),
        region=str(inventory.get("region", "")),
        collected_at=inventory.get("collected_at"),
        vpcs=[normalize_vpc(v) for v in raw_resources.get("vpcs", [])],
        subnets=[normalize_subnet(s) for s in raw_resources.get("subnets", [])],
        route_tables=[
            normalize_route_table(r) for r in raw_resources.get("route_tables", [])
        ],
        security_groups=[
            normalize_security_group(sg)
            for sg in raw_resources.get("security_groups", [])
        ],
        network_acls=[
            normalize_network_acl(acl)
            for acl in raw_resources.get("network_acls", [])
        ],
        ec2_instances=[
            normalize_ec2_instance(inst)
            for inst in raw_resources.get("ec2_instances", [])
        ],
        rds_instances=[
            normalize_rds_instance(db)
            for db in raw_resources.get("rds_instances", [])
        ],
        alerts=[normalize_alarm(a) for a in alerts_payload.get("alerts", [])],
        flow_logs=[
            normalize_flow_log_record(rec)
            for rec in flow_logs_payload.get("records", [])
        ],
        dns_lookups=[
            normalize_dns_lookup(rec)
            for rec in dns_payload.get("lookups", [])
        ],
    )
