"""Shared normalization helpers so offline sample mode and live Boto3 mode
emit the exact same CloudSage AI snapshot schema.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = "1.0"

_PROTOCOL_MAP = {
    "6": "tcp",
    "17": "udp",
    "1": "icmp",
    "-1": "-1",
}


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tags_to_dict(tags: Any) -> dict[str, str]:
    """Convert AWS Tag list [{'Key': k, 'Value': v}] or dict into a flat dict."""
    if isinstance(tags, dict):
        return {str(k): str(v) for k, v in tags.items()}
    if isinstance(tags, list):
        return {
            str(item["Key"]): str(item.get("Value", ""))
            for item in tags
            if isinstance(item, dict) and "Key" in item
        }
    return {}


def normalize_protocol(proto: Any) -> str:
    """Normalize AWS protocol numbers/strings into lowercase names."""
    text = str(proto if proto is not None else "-1").lower()
    return _PROTOCOL_MAP.get(text, text)


def _extract_name(raw: dict[str, Any], fallback_key: str) -> str:
    tags = tags_to_dict(raw.get("Tags") or raw.get("tags"))
    return str(raw.get("name") or tags.get("Name") or raw.get(fallback_key) or "")


def normalize_vpc(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize a VPC from either sample JSON or EC2 describe_vpcs."""
    vpc_id = str(raw.get("vpc_id") or raw.get("VpcId") or "")
    return {
        "vpc_id": vpc_id,
        "name": _extract_name(raw, "vpc_id") or vpc_id,
        "cidr_block": raw.get("cidr_block") or raw.get("CidrBlock") or "",
        "state": raw.get("state") or raw.get("State") or "unknown",
        "is_default": bool(raw.get("is_default", raw.get("IsDefault", False))),
        "enable_dns_support": bool(raw.get("enable_dns_support", True)),
        "enable_dns_hostnames": bool(raw.get("enable_dns_hostnames", False)),
        "internet_gateway_id": raw.get("internet_gateway_id"),
        "tags": tags_to_dict(raw.get("Tags") or raw.get("tags")),
    }


def normalize_subnet(raw: dict[str, Any], route_table_id: str | None = None) -> dict[str, Any]:
    """Normalize a subnet from either sample JSON or EC2 describe_subnets."""
    subnet_id = str(raw.get("subnet_id") or raw.get("SubnetId") or "")
    map_public = bool(
        raw.get("map_public_ip_on_launch", raw.get("MapPublicIpOnLaunch", False))
    )
    tier = raw.get("tier") or ("public" if map_public else "private")
    return {
        "subnet_id": subnet_id,
        "name": _extract_name(raw, "subnet_id") or subnet_id,
        "vpc_id": raw.get("vpc_id") or raw.get("VpcId") or "",
        "cidr_block": raw.get("cidr_block") or raw.get("CidrBlock") or "",
        "availability_zone": raw.get("availability_zone") or raw.get("AvailabilityZone") or "",
        "tier": tier,
        "map_public_ip_on_launch": map_public,
        "route_table_id": raw.get("route_table_id") or route_table_id,
        "state": raw.get("state") or raw.get("State") or "unknown",
    }


def _route_target(raw_route: dict[str, Any]) -> str:
    if "target" in raw_route:
        return str(raw_route["target"])
    for key in (
        "GatewayId",
        "NatGatewayId",
        "TransitGatewayId",
        "VpcPeeringConnectionId",
        "NetworkInterfaceId",
        "InstanceId",
    ):
        if raw_route.get(key):
            return str(raw_route[key])
    return "unknown"


def normalize_route_table(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize a route table from either sample JSON or EC2 describe_route_tables."""
    rtb_id = str(raw.get("route_table_id") or raw.get("RouteTableId") or "")
    raw_routes = raw.get("routes") if "routes" in raw else raw.get("Routes", [])
    routes = [
        {
            "destination_cidr": r.get("destination_cidr")
            or r.get("DestinationCidrBlock")
            or r.get("DestinationIpv6CidrBlock")
            or "",
            "target": _route_target(r),
            "state": str(r.get("state") or r.get("State") or "unknown").lower(),
        }
        for r in raw_routes
    ]

    raw_assocs = (
        raw.get("subnet_associations")
        if "subnet_associations" in raw
        else raw.get("Associations", [])
    )
    associations = [
        {
            "association_id": a.get("association_id") or a.get("RouteTableAssociationId") or "",
            "subnet_id": a.get("subnet_id") or a.get("SubnetId"),
            "main": bool(a.get("main", a.get("Main", False))),
        }
        for a in raw_assocs
    ]

    return {
        "route_table_id": rtb_id,
        "name": _extract_name(raw, "route_table_id") or rtb_id,
        "vpc_id": raw.get("vpc_id") or raw.get("VpcId") or "",
        "routes": routes,
        "subnet_associations": associations,
    }


def _normalize_sg_rules(raw_rules: list[dict[str, Any]], direction: str) -> list[dict[str, Any]]:
    """Expand AWS IpPermissions / IpPermissionsEgress or sample SG rules."""
    normalized: list[dict[str, Any]] = []
    cidr_field = "source_cidr" if direction == "ingress" else "destination_cidr"
    sg_field = (
        "source_security_group_id"
        if direction == "ingress"
        else "destination_security_group_id"
    )

    for rule in raw_rules:
        if "protocol" in rule:
            normalized.append(
                {
                    "protocol": normalize_protocol(rule.get("protocol")),
                    "from_port": rule.get("from_port", -1),
                    "to_port": rule.get("to_port", -1),
                    cidr_field: rule.get(cidr_field),
                    sg_field: rule.get(sg_field),
                    "description": rule.get("description") or "",
                }
            )
            continue

        protocol = normalize_protocol(rule.get("IpProtocol"))
        from_port = rule.get("FromPort", -1)
        to_port = rule.get("ToPort", -1)

        for ip_range in rule.get("IpRanges", []):
            normalized.append(
                {
                    "protocol": protocol,
                    "from_port": from_port,
                    "to_port": to_port,
                    cidr_field: ip_range.get("CidrIp"),
                    sg_field: None,
                    "description": ip_range.get("Description") or "",
                }
            )

        for pair in rule.get("UserIdGroupPairs", []):
            normalized.append(
                {
                    "protocol": protocol,
                    "from_port": from_port,
                    "to_port": to_port,
                    cidr_field: None,
                    sg_field: pair.get("GroupId"),
                    "description": pair.get("Description") or "",
                }
            )

    return normalized


def normalize_security_group(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize a security group from sample JSON or EC2 describe_security_groups."""
    group_id = str(raw.get("group_id") or raw.get("GroupId") or "")
    ingress_raw = (
        raw.get("ingress_rules")
        if "ingress_rules" in raw
        else raw.get("IpPermissions", [])
    )
    egress_raw = (
        raw.get("egress_rules")
        if "egress_rules" in raw
        else raw.get("IpPermissionsEgress", [])
    )
    return {
        "group_id": group_id,
        "group_name": raw.get("group_name") or raw.get("GroupName") or group_id,
        "vpc_id": raw.get("vpc_id") or raw.get("VpcId") or "",
        "description": raw.get("description") or raw.get("Description") or "",
        "ingress_rules": _normalize_sg_rules(ingress_raw, "ingress"),
        "egress_rules": _normalize_sg_rules(egress_raw, "egress"),
    }


def normalize_network_acl(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Network ACL from sample JSON or EC2 describe_network_acls."""
    nacl_id = str(raw.get("network_acl_id") or raw.get("NetworkAclId") or "")
    if "subnet_ids" in raw:
        subnet_ids = list(raw.get("subnet_ids", []))
    else:
        subnet_ids = [
            a["SubnetId"]
            for a in raw.get("Associations", [])
            if a.get("SubnetId")
        ]

    raw_entries = raw.get("entries") if "entries" in raw else raw.get("Entries", [])
    entries: list[dict[str, Any]] = []
    for entry in raw_entries:
        port_range = entry.get("PortRange") or {}
        entries.append(
            {
                "rule_number": entry.get("rule_number", entry.get("RuleNumber")),
                "protocol": normalize_protocol(
                    entry.get("protocol", entry.get("Protocol"))
                ),
                "from_port": entry.get("from_port", port_range.get("From", -1)),
                "to_port": entry.get("to_port", port_range.get("To", -1)),
                "cidr_block": entry.get("cidr_block") or entry.get("CidrBlock") or "",
                "rule_action": str(
                    entry.get("rule_action") or entry.get("RuleAction") or ""
                ).lower(),
                "egress": bool(entry.get("egress", entry.get("Egress", False))),
            }
        )

    return {
        "network_acl_id": nacl_id,
        "name": _extract_name(raw, "network_acl_id") or nacl_id,
        "vpc_id": raw.get("vpc_id") or raw.get("VpcId") or "",
        "is_default": bool(raw.get("is_default", raw.get("IsDefault", False))),
        "subnet_ids": subnet_ids,
        "entries": entries,
    }


def normalize_ec2_instance(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize an EC2 instance from sample JSON or EC2 describe_instances."""
    instance_id = str(raw.get("instance_id") or raw.get("InstanceId") or "")
    state_val = raw.get("state") or raw.get("State")
    if isinstance(state_val, dict):
        state_str = str(state_val.get("Name", "unknown"))
    else:
        state_str = str(state_val or "unknown")

    if "security_group_ids" in raw:
        sg_ids = list(raw.get("security_group_ids", []))
    else:
        sg_ids = [
            sg["GroupId"]
            for sg in raw.get("SecurityGroups", [])
            if sg.get("GroupId")
        ]

    placement = raw.get("Placement") or {}
    iam_profile = raw.get("iam_instance_profile")
    if not iam_profile and isinstance(raw.get("IamInstanceProfile"), dict):
        iam_profile = raw["IamInstanceProfile"].get("Arn")

    return {
        "instance_id": instance_id,
        "name": _extract_name(raw, "instance_id") or instance_id,
        "instance_type": raw.get("instance_type") or raw.get("InstanceType") or "",
        "state": state_str,
        "vpc_id": raw.get("vpc_id") or raw.get("VpcId") or "",
        "subnet_id": raw.get("subnet_id") or raw.get("SubnetId") or "",
        "availability_zone": raw.get("availability_zone")
        or placement.get("AvailabilityZone")
        or "",
        "private_ip": raw.get("private_ip") or raw.get("PrivateIpAddress"),
        "public_ip": raw.get("public_ip") or raw.get("PublicIpAddress"),
        "security_group_ids": sg_ids,
        "iam_instance_profile": iam_profile,
        "target_db_endpoint": raw.get("target_db_endpoint"),
        "target_db_port": raw.get("target_db_port"),
        "tags": tags_to_dict(raw.get("Tags") or raw.get("tags")),
    }


def normalize_rds_instance(
    raw: dict[str, Any],
    subnet_ip_lookup: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Normalize an RDS instance from sample JSON or RDS describe_db_instances."""
    db_id = str(raw.get("db_instance_id") or raw.get("DBInstanceIdentifier") or "")
    subnet_group = raw.get("DBSubnetGroup") or {}

    if "subnet_ids" in raw:
        subnet_ids = list(raw.get("subnet_ids", []))
    else:
        subnet_ids = [
            s["SubnetIdentifier"]
            for s in subnet_group.get("Subnets", [])
            if s.get("SubnetIdentifier")
        ]

    if "security_group_ids" in raw:
        sg_ids = list(raw.get("security_group_ids", []))
    else:
        sg_ids = [
            sg["VpcSecurityGroupId"]
            for sg in raw.get("VpcSecurityGroups", [])
            if sg.get("VpcSecurityGroupId")
        ]

    endpoint_obj = raw.get("Endpoint")
    if isinstance(endpoint_obj, dict):
        endpoint_addr = endpoint_obj.get("Address")
        port = endpoint_obj.get("Port")
    else:
        endpoint_addr = raw.get("endpoint")
        port = raw.get("port")

    primary_subnet = raw.get("primary_subnet_id") or (subnet_ids[0] if subnet_ids else None)
    private_ip = raw.get("private_ip") or (
        subnet_ip_lookup.get(primary_subnet) if subnet_ip_lookup and primary_subnet else None
    )

    return {
        "db_instance_id": db_id,
        "engine": raw.get("engine") or raw.get("Engine") or "",
        "engine_version": raw.get("engine_version") or raw.get("EngineVersion") or "",
        "instance_class": raw.get("instance_class") or raw.get("DBInstanceClass") or "",
        "state": raw.get("state") or raw.get("DBInstanceStatus") or "unknown",
        "vpc_id": raw.get("vpc_id") or subnet_group.get("VpcId") or "",
        "subnet_group_name": raw.get("subnet_group_name")
        or subnet_group.get("DBSubnetGroupName")
        or "",
        "subnet_ids": subnet_ids,
        "primary_subnet_id": primary_subnet,
        "availability_zone": raw.get("availability_zone")
        or raw.get("AvailabilityZone")
        or "",
        "private_ip": private_ip,
        "endpoint": endpoint_addr,
        "port": port,
        "publicly_accessible": bool(
            raw.get("publicly_accessible", raw.get("PubliclyAccessible", False))
        ),
        "multi_az": bool(raw.get("multi_az", raw.get("MultiAZ", False))),
        "security_group_ids": sg_ids,
        "tags": tags_to_dict(raw.get("TagList") or raw.get("tags")),
    }


def normalize_alarm(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize a CloudWatch alarm from sample JSON or describe_alarms."""
    if "alarm_name" in raw:
        return {
            "alarm_name": raw.get("alarm_name"),
            "resource_id": raw.get("resource_id"),
            "target_resource_id": raw.get("target_resource_id"),
            "service": raw.get("service", "UNKNOWN"),
            "metric_name": raw.get("metric_name"),
            "severity": raw.get("severity", "MEDIUM"),
            "state": raw.get("state", "ALARM"),
            "threshold": raw.get("threshold"),
            "current_value": raw.get("current_value"),
            "title": raw.get("title") or raw.get("alarm_name"),
            "description": raw.get("description") or "",
            "status": raw.get("status", "OPEN"),
            "detected_at": raw.get("detected_at"),
        }

    dimensions = {
        d["Name"]: d["Value"]
        for d in raw.get("Dimensions", [])
        if isinstance(d, dict) and "Name" in d and "Value" in d
    }
    resource_id = (
        dimensions.get("InstanceId")
        or dimensions.get("DBInstanceIdentifier")
        or raw.get("AlarmName")
    )
    namespace = str(raw.get("Namespace", ""))
    service = "RDS" if "RDS" in namespace else ("EC2" if "EC2" in namespace else "AWS")
    state_value = raw.get("StateValue", "INSUFFICIENT_DATA")
    updated_at = raw.get("StateUpdatedTimestamp")
    detected_at = (
        updated_at.strftime("%Y-%m-%dT%H:%M:%SZ")
        if hasattr(updated_at, "strftime")
        else updated_at
    )

    return {
        "alarm_name": raw.get("AlarmName"),
        "resource_id": resource_id,
        "target_resource_id": None,
        "service": service,
        "metric_name": raw.get("MetricName"),
        "severity": "HIGH" if state_value == "ALARM" else "LOW",
        "state": state_value,
        "threshold": raw.get("Threshold"),
        "current_value": None,
        "title": raw.get("AlarmName"),
        "description": raw.get("StateReason") or raw.get("AlarmDescription") or "",
        "status": "OPEN" if state_value == "ALARM" else "RESOLVED",
        "detected_at": detected_at,
    }


def normalize_flow_log_record(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize a VPC flow log record from sample JSON or parsed log event."""
    return {
        "interface_id": raw.get("interface_id", ""),
        "subnet_id": raw.get("subnet_id"),
        "src_addr": raw.get("src_addr", ""),
        "dst_addr": raw.get("dst_addr", ""),
        "src_port": raw.get("src_port"),
        "dst_port": raw.get("dst_port"),
        "protocol": str(raw.get("protocol", "")),
        "packets": raw.get("packets"),
        "bytes": raw.get("bytes"),
        "start_time": raw.get("start_time"),
        "end_time": raw.get("end_time"),
        "action": str(raw.get("action", "")).upper(),
        "log_status": raw.get("log_status", "OK"),
    }


def normalize_dns_lookup(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize an offline DNS lookup result for an RDS (or other) hostname.

    This is resolution evidence only. It is separate from VPC
    enable_dns_support / enable_dns_hostnames configuration flags.
    """
    resolved = raw.get("resolved_ips") or raw.get("ResolvedIps") or []
    if isinstance(resolved, str):
        resolved_ips = [resolved]
    elif isinstance(resolved, list):
        resolved_ips = [str(ip).strip() for ip in resolved if ip and str(ip).strip()]
    else:
        resolved_ips = []

    status = str(raw.get("status") or "").strip().upper()
    if not status:
        status = "SUCCESS" if resolved_ips else "UNKNOWN"

    return {
        "query_name": str(raw.get("query_name") or raw.get("QueryName") or "").strip(),
        "query_type": str(raw.get("query_type") or raw.get("QueryType") or "A").strip().upper(),
        "status": status,
        "resolved_ips": resolved_ips,
        "expected_ip": raw.get("expected_ip") or raw.get("ExpectedIp"),
        "error": raw.get("error") or raw.get("Error"),
        "resolver": raw.get("resolver") or raw.get("Resolver") or "unknown",
        "source": raw.get("source") or raw.get("Source") or "unknown",
        "queried_at": raw.get("queried_at") or raw.get("QueriedAt"),
        "notes": raw.get("notes") or raw.get("Notes") or "",
    }


def build_snapshot(
    *,
    source_mode: str,
    account_id: str,
    region: str,
    collected_at: str | None = None,
    vpcs: list[dict[str, Any]] | None = None,
    subnets: list[dict[str, Any]] | None = None,
    route_tables: list[dict[str, Any]] | None = None,
    security_groups: list[dict[str, Any]] | None = None,
    network_acls: list[dict[str, Any]] | None = None,
    ec2_instances: list[dict[str, Any]] | None = None,
    rds_instances: list[dict[str, Any]] | None = None,
    alerts: list[dict[str, Any]] | None = None,
    flow_logs: list[dict[str, Any]] | None = None,
    dns_lookups: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble the canonical CloudSage AI collector output payload."""
    return {
        "schema_version": SCHEMA_VERSION,
        "source_mode": source_mode,
        "account_id": account_id,
        "region": region,
        "collected_at": collected_at or utc_now_iso(),
        "resources": {
            "vpcs": vpcs or [],
            "subnets": subnets or [],
            "route_tables": route_tables or [],
            "security_groups": security_groups or [],
            "network_acls": network_acls or [],
            "ec2_instances": ec2_instances or [],
            "rds_instances": rds_instances or [],
        },
        "alerts": alerts or [],
        "flow_logs": flow_logs or [],
        "dns_lookups": dns_lookups or [],
    }
