"""Live AWS Boto3 collector producing the same normalized snapshot as offline mode."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from .normalizer import (
    build_snapshot,
    normalize_alarm,
    normalize_ec2_instance,
    normalize_flow_log_record,
    normalize_network_acl,
    normalize_rds_instance,
    normalize_route_table,
    normalize_security_group,
    normalize_subnet,
    normalize_vpc,
)


def _paginate(client: Any, operation: str, result_key: str) -> list[dict[str, Any]]:
    paginator = client.get_paginator(operation)
    items: list[dict[str, Any]] = []
    for page in paginator.paginate():
        items.extend(page.get(result_key, []))
    return items


def _parse_flow_log_message(message: str) -> dict[str, Any] | None:
    """Parse standard AWS VPC Flow Log space-delimited line."""
    parts = message.strip().split()
    if len(parts) < 14 or parts[0] == "version":
        return None
    try:
        start_ts = datetime.fromtimestamp(int(parts[10]), tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        end_ts = datetime.fromtimestamp(int(parts[11]), tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    except ValueError:
        start_ts, end_ts = None, None

    return normalize_flow_log_record(
        {
            "interface_id": parts[2],
            "src_addr": parts[3],
            "dst_addr": parts[4],
            "src_port": int(parts[5]) if parts[5].isdigit() else None,
            "dst_port": int(parts[6]) if parts[6].isdigit() else None,
            "protocol": parts[7],
            "packets": int(parts[8]) if parts[8].isdigit() else None,
            "bytes": int(parts[9]) if parts[9].isdigit() else None,
            "start_time": start_ts,
            "end_time": end_ts,
            "action": parts[12],
            "log_status": parts[13],
        }
    )


def _collect_vpc_dns_and_igw(
    ec2_client: Any, raw_vpcs: list[dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    igw_by_vpc: dict[str, str] = {}
    for igw in _paginate(ec2_client, "describe_internet_gateways", "InternetGateways"):
        for attachment in igw.get("Attachments", []):
            if attachment.get("VpcId"):
                igw_by_vpc[attachment["VpcId"]] = igw["InternetGatewayId"]

    enriched: dict[str, dict[str, Any]] = {}
    for vpc in raw_vpcs:
        vpc_id = vpc["VpcId"]
        dns_support = ec2_client.describe_vpc_attribute(
            VpcId=vpc_id, Attribute="enableDnsSupport"
        )["EnableDnsSupport"]["Value"]
        dns_hostnames = ec2_client.describe_vpc_attribute(
            VpcId=vpc_id, Attribute="enableDnsHostnames"
        )["EnableDnsHostnames"]["Value"]
        enriched[vpc_id] = {
            "enable_dns_support": dns_support,
            "enable_dns_hostnames": dns_hostnames,
            "internet_gateway_id": igw_by_vpc.get(vpc_id),
        }
    return enriched


def _collect_flow_logs(logs_client: Any, log_group_name: str | None) -> list[dict[str, Any]]:
    if not log_group_name:
        return []
    start_ms = int((datetime.now(timezone.utc) - timedelta(minutes=15)).timestamp() * 1000)
    response = logs_client.filter_log_events(
        logGroupName=log_group_name,
        startTime=start_ms,
        limit=100,
    )
    records: list[dict[str, Any]] = []
    for event in response.get("events", []):
        parsed = _parse_flow_log_message(event.get("message", ""))
        if parsed:
            records.append(parsed)
    return records


def collect_live_snapshot(
    *,
    region: str = "ap-south-1",
    profile_name: str | None = None,
    flow_log_group_name: str | None = None,
    session: Any | None = None,
) -> dict[str, Any]:
    """Collect live AWS inventory, CloudWatch alarms, and optional VPC flow logs via Boto3."""
    if session is None:
        try:
            import boto3
        except ImportError as exc:
            raise RuntimeError(
                "boto3 is required for live AWS collection (USE_SAMPLE_DATA=false). "
                "Install dependencies from collectors/aws-python/requirements.txt."
            ) from exc
        session = boto3.Session(profile_name=profile_name or None, region_name=region)

    sts = session.client("sts")
    ec2 = session.client("ec2", region_name=region)
    rds = session.client("rds", region_name=region)
    cloudwatch = session.client("cloudwatch", region_name=region)
    logs = session.client("logs", region_name=region)

    account_id = str(sts.get_caller_identity()["Account"])

    raw_vpcs = _paginate(ec2, "describe_vpcs", "Vpcs")
    vpc_extras = _collect_vpc_dns_and_igw(ec2, raw_vpcs)
    vpcs = [
        normalize_vpc({**vpc, **vpc_extras.get(vpc["VpcId"], {})})
        for vpc in raw_vpcs
    ]

    raw_route_tables = _paginate(ec2, "describe_route_tables", "RouteTables")
    route_tables = [normalize_route_table(rtb) for rtb in raw_route_tables]
    subnet_to_rtb = {
        assoc["subnet_id"]: rtb["route_table_id"]
        for rtb in route_tables
        for assoc in rtb["subnet_associations"]
        if assoc.get("subnet_id")
    }

    raw_subnets = _paginate(ec2, "describe_subnets", "Subnets")
    subnets = [
        normalize_subnet(s, route_table_id=subnet_to_rtb.get(s["SubnetId"]))
        for s in raw_subnets
    ]

    security_groups = [
        normalize_security_group(sg)
        for sg in _paginate(ec2, "describe_security_groups", "SecurityGroups")
    ]
    network_acls = [
        normalize_network_acl(acl)
        for acl in _paginate(ec2, "describe_network_acls", "NetworkAcls")
    ]

    ec2_instances: list[dict[str, Any]] = []
    for reservation in _paginate(ec2, "describe_instances", "Reservations"):
        for inst in reservation.get("Instances", []):
            ec2_instances.append(normalize_ec2_instance(inst))

    rds_instances = [
        normalize_rds_instance(db)
        for db in _paginate(rds, "describe_db_instances", "DBInstances")
    ]

    alerts = [
        normalize_alarm(alarm)
        for alarm in _paginate(cloudwatch, "describe_alarms", "MetricAlarms")
    ]
    flow_logs = _collect_flow_logs(logs, flow_log_group_name)

    return build_snapshot(
        source_mode="live",
        account_id=account_id,
        region=region,
        vpcs=vpcs,
        subnets=subnets,
        route_tables=route_tables,
        security_groups=security_groups,
        network_acls=network_acls,
        ec2_instances=ec2_instances,
        rds_instances=rds_instances,
        alerts=alerts,
        flow_logs=flow_logs,
        # Live mode does not collect DNS query evidence yet; keep schema parity.
        dns_lookups=[],
    )
