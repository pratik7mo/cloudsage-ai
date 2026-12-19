"""Deterministic network troubleshooting engine for CloudSage AI.

Consumes a normalized snapshot dictionary (such as the output of
collectors/aws-python/src/main.py:collect_snapshot) without performing
JSON file I/O or AWS API calls inside the diagnostic rules.
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any

"""here all the constants are defined for the ports for the ephemeral ports and the protocol aliases. here port aliases use for the tcp, udp, icmp, all."""
EPHEMERAL_PORT_START = 1024
EPHEMERAL_PORT_END = 65535

# Default CloudWatch CPUUtilization threshold (%) when an alert omits threshold.
DEFAULT_EC2_CPU_THRESHOLD = 85.0

_PROTOCOL_ALIASES = {
    "6": "tcp",
    "tcp": "tcp",
    "17": "udp",
    "udp": "udp",
    "1": "icmp",
    "icmp": "icmp",
    "-1": "all",
    "all": "all",
}


def normalize_protocol_name(protocol: Any) -> str:
    """Normalize protocol strings or IANA numbers ('6' -> 'tcp', '-1' -> 'all')."""
    if protocol is None:
        return "all"
    key = str(protocol).strip().lower()
    return _PROTOCOL_ALIASES.get(key, key)


def matches_tcp(protocol: Any) -> bool:
    """Return True if a rule/flow-log protocol matches TCP ('tcp', '6', or all)."""
    normalized = normalize_protocol_name(protocol)
    return normalized in {"tcp", "all"}


def _safe_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _safe_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def port_in_range(port: int, from_port: Any, to_port: Any, protocol: Any = "tcp") -> bool:
    """Return True if port falls within [from_port, to_port] or wildcard (-1/all)."""
    if normalize_protocol_name(protocol) == "all":
        return True
    start = _safe_int(from_port)
    end = _safe_int(to_port)
    if start is None or end is None:
        return False
    if start == -1 and end == -1:
        return True
    return start <= port <= end


def port_range_covers(
    required_start: int,
    required_end: int,
    from_port: Any,
    to_port: Any,
    protocol: Any = "tcp",
) -> bool:
    """Return True if a rule covers the full [required_start, required_end] range."""
    if normalize_protocol_name(protocol) == "all":
        return True
    start = _safe_int(from_port)
    end = _safe_int(to_port)
    if start is None or end is None:
        return False
    if start == -1 and end == -1:
        return True
    return start <= required_start and end >= required_end


def port_range_overlaps(
    target_start: int,
    target_end: int,
    from_port: Any,
    to_port: Any,
    protocol: Any = "tcp",
) -> bool:
    """Return True if a rule overlaps any part of [target_start, target_end]."""
    if normalize_protocol_name(protocol) == "all":
        return True
    start = _safe_int(from_port)
    end = _safe_int(to_port)
    if start is None or end is None:
        return False
    if start == -1 and end == -1:
        return True
    return start <= target_end and end >= target_start


def cidr_contains_ip(cidr: Any, ip: Any) -> bool:
    """Safely check if an IPv4/IPv6 CIDR contains the given IP address."""
    if not cidr or not ip:
        return False
    try:
        network = ipaddress.ip_network(str(cidr), strict=False)
        address = ipaddress.ip_address(str(ip))
        return address in network
    except ValueError:
        return False

""" Here we check if two CIDRs overlap (e.g. '0.0.0.0/0' covers '10.0.11.0/24')."""
def cidr_overlaps(cidr_a: Any, cidr_b: Any) -> bool:
    """Safely check if two CIDRs overlap (e.g. '0.0.0.0/0' covers '10.0.11.0/24')."""
    if not cidr_a or not cidr_b:
        return False
    try:
        net_a = ipaddress.ip_network(str(cidr_a), strict=False)
        net_b = ipaddress.ip_network(str(cidr_b), strict=False)
        return net_a.overlaps(net_b)
    except ValueError:
        return False


def build_finding(
    *,
    scenario_id: str,
    title: str,
    status: str,
    severity: str,
    confidence: float,
    affected_resources: list[dict[str, Any]],
    evidence: list[str],
    root_cause: str,
    recommended_fix: str,
    missing_information: list[str] | None = None,
) -> dict[str, Any]:
    """Create a normalized diagnostic finding dictionary."""
    return {
        "scenario_id": scenario_id,
        "title": title,
        "status": status,
        "severity": severity,
        "confidence": round(confidence, 2),
        "affected_resources": affected_resources,
        "evidence": evidence,
        "missing_information": missing_information or [],
        "root_cause": root_cause,
        "recommended_fix": recommended_fix,
    }

"""This function is to collect the resources from the snapshot and index them for fast rule lookups."""
def index_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Safely index normalized snapshot sections for fast rule lookups."""
    safe_snapshot = snapshot if isinstance(snapshot, dict) else {}
    resources = safe_snapshot.get("resources")
    if not isinstance(resources, dict):
        resources = {}

    vpcs = resources.get("vpcs") or []
    subnets = resources.get("subnets") or []
    route_tables = resources.get("route_tables") or []
    security_groups = resources.get("security_groups") or []
    network_acls = resources.get("network_acls") or []
    ec2_instances = resources.get("ec2_instances") or []
    rds_instances = resources.get("rds_instances") or []

    route_tables_by_id = {
        rtb["route_table_id"]: rtb
        for rtb in route_tables
        if isinstance(rtb, dict) and rtb.get("route_table_id")
    }
    route_table_by_subnet: dict[str, dict[str, Any]] = {}
    for rtb in route_tables:
        if not isinstance(rtb, dict):
            continue
        for assoc in rtb.get("subnet_associations") or []:
            if isinstance(assoc, dict) and assoc.get("subnet_id"):
                route_table_by_subnet[assoc["subnet_id"]] = rtb

    for subnet in subnets:
        if (
            isinstance(subnet, dict)
            and subnet.get("subnet_id")
            and subnet["subnet_id"] not in route_table_by_subnet
            and subnet.get("route_table_id") in route_tables_by_id
        ):
            route_table_by_subnet[subnet["subnet_id"]] = route_tables_by_id[
                subnet["route_table_id"]
            ]

    nacl_by_subnet: dict[str, dict[str, Any]] = {}
    for nacl in network_acls:
        if not isinstance(nacl, dict):
            continue
        for subnet_id in nacl.get("subnet_ids") or []:
            nacl_by_subnet[subnet_id] = nacl

    return {
        "vpcs": vpcs,
        "subnets": subnets,
        "route_tables": route_tables,
        "security_groups": security_groups,
        "network_acls": network_acls,
        "ec2_instances": ec2_instances,
        "rds_instances": rds_instances,
        "alerts": safe_snapshot.get("alerts") or [],
        "flow_logs": safe_snapshot.get("flow_logs") or [],
        "dns_lookups": safe_snapshot.get("dns_lookups") or [],
        "vpcs_by_id": {
            v["vpc_id"]: v for v in vpcs if isinstance(v, dict) and v.get("vpc_id")
        },
        "subnets_by_id": {
            s["subnet_id"]: s
            for s in subnets
            if isinstance(s, dict) and s.get("subnet_id")
        },
        "route_tables_by_id": route_tables_by_id,
        "route_table_by_subnet": route_table_by_subnet,
        "security_groups_by_id": {
            sg["group_id"]: sg
            for sg in security_groups
            if isinstance(sg, dict) and sg.get("group_id")
        },
        "nacl_by_subnet": nacl_by_subnet,
    }


# FLOW LOGS — helpers filter log rows. They do not create a finding yet.
# Step 2 adds find_ec2_rds_flow_logs() to keep only EC2-to-RDS traffic.
def find_matching_flow_logs(
    flow_logs: list[dict[str, Any]],
    *,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    dst_port: int | None = None,
    protocol: str = "tcp",
    action: str | None = None,
) -> list[dict[str, Any]]:
    """Filter VPC Flow Logs as supporting traffic evidence (handles 'tcp' and '6')."""
    matches: list[dict[str, Any]] = []
    expected_proto = normalize_protocol_name(protocol)
    expected_action = action.upper() if action else None

    for record in flow_logs:
        if not isinstance(record, dict):
            continue
        if src_ip and record.get("src_addr") != src_ip:
            continue
        if dst_ip and record.get("dst_addr") != dst_ip:
            continue
        if dst_port is not None and _safe_int(record.get("dst_port")) != dst_port:
            continue
        if expected_proto == "tcp" and not matches_tcp(record.get("protocol")):
            continue
        if expected_action and str(record.get("action", "")).upper() != expected_action:
            continue
        matches.append(record)

    return matches


# =============================================================================
# FLOW LOGS — Step 2: identify EC2-to-RDS traffic
#
# A Flow Log row is only useful for this scenario when it belongs to the
# application talking to PostgreSQL. The request looks like:
#   src_addr = EC2 private IP
#   dst_addr = RDS private IP
#   dst_port = database port (usually 5432)
#   protocol = TCP ("6" or "tcp")
#
# The reply, when it exists, is the reverse:
#   src_addr = RDS private IP
#   dst_addr = EC2 private IP
#   src_port = database port
#
# This function only selects those records. It does not decide PASS or FAIL.
# =============================================================================
def find_ec2_rds_flow_logs(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    flow_logs: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """Select Flow Log rows for the EC2-to-RDS PostgreSQL path.

    Returns the forward request rows (EC2 -> RDS on the database port) and the
    reverse reply rows (RDS -> EC2 from the database port). Missing or invalid
    private IPs are recorded in missing_information. An empty records list is
    still a valid result when the IPs are known but no row matches.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    port = _listen_port(rds)
    safe_logs = flow_logs if isinstance(flow_logs, list) else []

    missing: list[str] = []
    ec2_state, ec2_ip = _classify_ip(ec2.get("private_ip") if isinstance(ec2, dict) else None)
    rds_state, rds_ip = _classify_ip(rds.get("private_ip") if isinstance(rds, dict) else None)

    if ec2_state != "valid" or not ec2_ip:
        if ec2_state == "invalid":
            missing.append(f"EC2 {ec2_id} private_ip '{ec2_ip}' is not a valid IP address.")
        else:
            missing.append(f"EC2 {ec2_id} has no private_ip.")
        ec2_ip = None
    if rds_state != "valid" or not rds_ip:
        if rds_state == "invalid":
            missing.append(f"RDS {rds_id} private_ip '{rds_ip}' is not a valid IP address.")
        else:
            missing.append(f"RDS {rds_id} has no private_ip.")
        rds_ip = None

    forward: list[dict[str, Any]] = []
    reverse: list[dict[str, Any]] = []
    if ec2_ip and rds_ip:
        # Request: EC2 sends TCP to the database port.
        forward = find_matching_flow_logs(
            safe_logs,
            src_ip=ec2_ip,
            dst_ip=rds_ip,
            dst_port=port,
            protocol="tcp",
        )
        # Reply: RDS answers from the database port back to EC2.
        for record in safe_logs:
            if not isinstance(record, dict):
                continue
            if record.get("src_addr") != rds_ip:
                continue
            if record.get("dst_addr") != ec2_ip:
                continue
            if not matches_tcp(record.get("protocol")):
                continue
            if _safe_int(record.get("src_port")) != port:
                continue
            reverse.append(record)

    records = list(forward)
    for record in reverse:
        if record not in records:
            records.append(record)

    return {
        "ec2_ip": ec2_ip,
        "rds_ip": rds_ip,
        "port": port,
        "forward": forward,
        "reverse": reverse,
        "records": records,
        "missing_information": missing,
    }


# =============================================================================
# FLOW LOGS — Step 3: classify ACCEPT and REJECT evidence
#
# Flow Logs only say what a monitored interface saw. They do not say whether
# the application connected successfully, and a REJECT row does not name the
# Security Group or Network ACL that dropped the packet.
#
# This function only classifies the selected EC2-RDS rows from Step 2. It does
# not return PASS or FAIL for the whole diagnostic yet.
# =============================================================================
def analyze_flow_log_actions(selection: dict[str, Any] | None) -> dict[str, Any]:
    """Classify ACCEPT, REJECT, NODATA, and SKIPDATA on selected Flow Log rows.

    Input is the dictionary from find_ec2_rds_flow_logs(). summary is one of:
    ACCEPT, REJECT, MIXED, NO_MATCH, NODATA, SKIPDATA, or UNKNOWN when the
    selection itself is incomplete. ACCEPT never means the database session
    succeeded. REJECT never names which control blocked the packet.
    """
    safe = selection if isinstance(selection, dict) else {}
    records = [r for r in (safe.get("records") or []) if isinstance(r, dict)]
    missing = list(safe.get("missing_information") or [])
    ec2_ip = safe.get("ec2_ip")
    rds_ip = safe.get("rds_ip")
    port = safe.get("port")

    accept_records: list[dict[str, Any]] = []
    reject_records: list[dict[str, Any]] = []
    nodata_records: list[dict[str, Any]] = []
    skipdata_records: list[dict[str, Any]] = []
    other_status_records: list[dict[str, Any]] = []

    for record in records:
        log_status = str(record.get("log_status") or "OK").strip().upper()
        if log_status == "NODATA":
            nodata_records.append(record)
            continue
        if log_status == "SKIPDATA":
            skipdata_records.append(record)
            continue
        if log_status not in {"", "OK"}:
            other_status_records.append(record)

        action = str(record.get("action") or "").strip().upper()
        if action == "ACCEPT":
            accept_records.append(record)
        elif action == "REJECT":
            reject_records.append(record)

    evidence: list[str] = []
    caveats = [
        "An ACCEPT Flow Log does not prove the application successfully connected to RDS.",
        "A REJECT Flow Log does not by itself identify whether a Security Group or Network ACL blocked the packet.",
    ]

    if missing and not records:
        summary = "UNKNOWN"
        evidence.append(
            "[UNKNOWN] EC2-to-RDS Flow Logs could not be classified because a private IP is missing."
        )
    elif not records:
        if nodata_records:
            summary = "NODATA"
            evidence.append(
                "[NODATA] Matching Flow Log rows reported NODATA, so no traffic was recorded for this interval."
            )
        elif skipdata_records:
            summary = "SKIPDATA"
            evidence.append(
                "[SKIPDATA] Matching Flow Log rows reported SKIPDATA, so some traffic could not be captured."
            )
        else:
            summary = "NO_MATCH"
            evidence.append(
                "[NO_MATCH] No Flow Log rows match EC2-to-RDS TCP traffic "
                f"from {ec2_ip or 'unknown'} to {rds_ip or 'unknown'} on port {port}."
            )
    elif accept_records and reject_records:
        summary = "MIXED"
        evidence.append(
            f"[MIXED] Found {len(accept_records)} ACCEPT and {len(reject_records)} REJECT "
            f"Flow Log row(s) for TCP {port} between {ec2_ip} and {rds_ip}."
        )
        evidence.append(
            "[MIXED] ACCEPT at one interface can still be REJECT at another; "
            "REJECT is the stronger signal that some monitored control blocked the path."
        )
    elif reject_records:
        summary = "REJECT"
        evidence.append(
            f"[REJECT] Found {len(reject_records)} REJECT Flow Log row(s) for TCP {port} "
            f"from {ec2_ip} to {rds_ip}."
        )
    elif accept_records:
        summary = "ACCEPT"
        evidence.append(
            f"[ACCEPT] Found {len(accept_records)} ACCEPT Flow Log row(s) for TCP {port} "
            f"between {ec2_ip} and {rds_ip}, and no REJECT row for that path."
        )
    elif nodata_records and not accept_records and not reject_records:
        summary = "NODATA"
        evidence.append(
            "[NODATA] Matching Flow Log rows reported NODATA, so no traffic was recorded for this interval."
        )
    elif skipdata_records and not accept_records and not reject_records:
        summary = "SKIPDATA"
        evidence.append(
            "[SKIPDATA] Matching Flow Log rows reported SKIPDATA, so some traffic could not be captured."
        )
    else:
        summary = "NO_MATCH"
        evidence.append(
            "[NO_MATCH] Matching Flow Log rows had no ACCEPT or REJECT action that could be classified."
        )

    if nodata_records and summary not in {"NODATA", "UNKNOWN"}:
        evidence.append(
            f"[NODATA] Also saw {len(nodata_records)} NODATA row(s) among the selected Flow Logs."
        )
    if skipdata_records and summary not in {"SKIPDATA", "UNKNOWN"}:
        evidence.append(
            f"[SKIPDATA] Also saw {len(skipdata_records)} SKIPDATA row(s) among the selected Flow Logs."
        )

    return {
        "summary": summary,
        "ec2_ip": ec2_ip,
        "rds_ip": rds_ip,
        "port": port,
        "accept_count": len(accept_records),
        "reject_count": len(reject_records),
        "nodata_count": len(nodata_records),
        "skipdata_count": len(skipdata_records),
        "accept_records": accept_records,
        "reject_records": reject_records,
        "nodata_records": nodata_records,
        "skipdata_records": skipdata_records,
        "forward_count": len(safe.get("forward") or []),
        "reverse_count": len(safe.get("reverse") or []),
        "evidence": evidence,
        "caveats": caveats,
        "missing_information": missing,
    }


# =============================================================================
# FLOW LOGS — Step 4: diagnostic check for the EC2-to-RDS path
#
# This turns Step 2 (select rows) and Step 3 (classify actions) into a single
# PASS / FAIL / UNKNOWN result. build_flow_logs_finding() stores it, and
# analyze_snapshot() appends that finding for each EC2-RDS pair.
#
# Status rules:
#   FAIL    — at least one relevant REJECT row exists (including MIXED with ACCEPT)
#   PASS    — relevant rows show ACCEPT only, with no REJECT
#   UNKNOWN — missing IPs, no matching rows, NODATA, SKIPDATA, or incomplete evidence
#
# ACCEPT still does not prove the database session succeeded. REJECT still does
# not name the Security Group or Network ACL that dropped the packet.
# =============================================================================
def check_vpc_flow_logs(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    indexed: dict[str, Any],
) -> dict[str, Any]:
    """Check VPC Flow Logs for EC2-to-RDS PostgreSQL traffic evidence.

    Reads indexed["flow_logs"], selects the EC2-RDS rows, classifies ACCEPT and
    REJECT, then returns PASS, FAIL, or UNKNOWN with evidence and caveats.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    flow_logs = indexed.get("flow_logs") if isinstance(indexed, dict) else None
    if not isinstance(flow_logs, list):
        flow_logs = []

    selection = find_ec2_rds_flow_logs(ec2, rds, flow_logs)
    analysis = analyze_flow_log_actions(selection)
    summary = str(analysis.get("summary") or "UNKNOWN")
    port = analysis.get("port") or _listen_port(rds)
    evidence = list(analysis.get("evidence") or [])
    missing = list(analysis.get("missing_information") or [])
    caveats = list(analysis.get("caveats") or [])

    if summary in {"REJECT", "MIXED"}:
        status = "FAIL"
        if summary == "MIXED":
            evidence.append(
                f"[FAIL] EC2 {ec2_id} to RDS {rds_id} has REJECT Flow Log evidence on TCP {port}, "
                "even though some ACCEPT rows also exist."
            )
        else:
            evidence.append(
                f"[FAIL] EC2 {ec2_id} to RDS {rds_id} has REJECT Flow Log evidence on TCP {port}."
            )
    elif summary == "ACCEPT":
        status = "PASS"
        evidence.append(
            f"[PASS] EC2 {ec2_id} to RDS {rds_id} has ACCEPT Flow Log evidence on TCP {port} "
            "and no REJECT row for that path."
        )
    else:
        # NO_MATCH, NODATA, SKIPDATA, UNKNOWN, or anything incomplete.
        status = "UNKNOWN"
        if summary == "NO_MATCH":
            if not flow_logs:
                missing.append(
                    "Snapshot has no flow_logs records. "
                    "Pass the collector snapshot (inventory + sample_vpc_flow_logs.json), "
                    "not sample_aws_inventory.json alone."
                )
                evidence.append(
                    f"[UNKNOWN] No flow_logs were present in the snapshot for EC2 {ec2_id} to RDS {rds_id}. "
                    "Load the collector sample snapshot so Flow Logs are included."
                )
            else:
                evidence.append(
                    f"[UNKNOWN] No Flow Log evidence was found for EC2 {ec2_id} to RDS {rds_id} on TCP {port}."
                )
        elif summary == "NODATA":
            evidence.append(
                f"[UNKNOWN] Flow Logs reported NODATA for EC2 {ec2_id} to RDS {rds_id}, so traffic was not recorded."
            )
        elif summary == "SKIPDATA":
            evidence.append(
                f"[UNKNOWN] Flow Logs reported SKIPDATA for EC2 {ec2_id} to RDS {rds_id}, so some traffic was not captured."
            )
        elif summary == "UNKNOWN" and missing:
            evidence.append(
                f"[UNKNOWN] Cannot judge Flow Logs for EC2 {ec2_id} to RDS {rds_id} because required addresses are missing."
            )
        else:
            evidence.append(
                f"[UNKNOWN] Flow Log evidence for EC2 {ec2_id} to RDS {rds_id} on TCP {port} is incomplete."
            )

    return {
        "status": status,
        "summary": summary,
        "port": port,
        "ec2_ip": analysis.get("ec2_ip"),
        "rds_ip": analysis.get("rds_ip"),
        "accept_count": analysis.get("accept_count", 0),
        "reject_count": analysis.get("reject_count", 0),
        "nodata_count": analysis.get("nodata_count", 0),
        "skipdata_count": analysis.get("skipdata_count", 0),
        "forward_count": analysis.get("forward_count", 0),
        "reverse_count": analysis.get("reverse_count", 0),
        "accept_records": list(analysis.get("accept_records") or []),
        "reject_records": list(analysis.get("reject_records") or []),
        "evidence": evidence,
        "caveats": caveats,
        "missing_information": missing,
    }


# NACL — helper only. This scores one NACL rule list. It is not wired into
# resource identification, VPC validation, or private IP validation yet.
def evaluate_nacl_tcp_range(
    nacl: dict[str, Any] | None,
    *,
    egress: bool,
    peer_cidr_or_ip: str,
    port_start: int,
    port_end: int,
) -> dict[str, Any]:
    """Evaluate ordered NACL entries for TCP traffic over [port_start, port_end].

    AWS NACLs are stateless and evaluated in ascending rule_number order; the
    first matching rule wins, and unmatched traffic hits the implicit deny (*).
    """
    if not isinstance(nacl, dict):
        return {
            "status": "UNKNOWN",
            "allowed": None,
            "matched_rule": None,
            "blocking_rule": None,
            "reason": "No Network ACL associated with subnet.",
        }

    directional_entries = [
        entry
        for entry in (nacl.get("entries") or [])
        if isinstance(entry, dict) and bool(entry.get("egress", False)) is egress
    ]
    sorted_entries = sorted(
        directional_entries,
        key=lambda e: _safe_int(e.get("rule_number"))
        if _safe_int(e.get("rule_number")) is not None
        else 32767,
    )

    is_ip = "/" not in peer_cidr_or_ip
    for entry in sorted_entries:
        rule_num = _safe_int(entry.get("rule_number"))
        if rule_num == 32767:
            continue
        if not matches_tcp(entry.get("protocol")):
            continue

        entry_cidr = entry.get("cidr_block")
        cidr_matches = (
            cidr_contains_ip(entry_cidr, peer_cidr_or_ip)
            if is_ip
            else cidr_overlaps(entry_cidr, peer_cidr_or_ip)
        )
        if not cidr_matches:
            continue

        from_p = entry.get("from_port", -1)
        to_p = entry.get("to_port", -1)
        proto = entry.get("protocol", "tcp")
        action = str(entry.get("rule_action") or "").lower()

        if action == "deny" and port_range_overlaps(
            port_start, port_end, from_p, to_p, proto
        ):
            return {
                "status": "DENIED",
                "allowed": False,
                "matched_rule": entry,
                "blocking_rule": entry,
                "reason": (
                    f"Explicit NACL deny rule #{entry.get('rule_number')} blocks "
                    f"ports {from_p}-{to_p} for {entry_cidr}."
                ),
            }

        if action == "allow" and port_range_covers(
            port_start, port_end, from_p, to_p, proto
        ):
            return {
                "status": "ALLOWED",
                "allowed": True,
                "matched_rule": entry,
                "blocking_rule": None,
                "reason": (
                    f"NACL allow rule #{entry.get('rule_number')} permits "
                    f"ports {port_start}-{port_end} for {entry_cidr}."
                ),
            }

    return {
        "status": "IMPLICIT_DENY",
        "allowed": False,
        "matched_rule": None,
        "blocking_rule": None,
        "reason": (
            f"No matching NACL allow rule covers TCP ports {port_start}-{port_end} "
            f"for {peer_cidr_or_ip}; traffic falls through to implicit deny (*)."
        ),
    }


# =============================================================================
# RESOURCE IDENTIFICATION
# This is the first step. It does not check the VPC and it does not check IPs.
# It only answers: which application EC2 and which PostgreSQL RDS are the pair?
# Later checks (VPC validation, private IP validation) use that pair.
# =============================================================================
def _is_postgres_rds(rds: dict[str, Any]) -> bool:
    """Resource identification: True when this RDS engine is PostgreSQL."""
    engine = str(rds.get("engine") or "").strip().lower()
    return engine in {"postgres", "postgresql"}


def identify_ec2_and_rds_targets(
    indexed: dict[str, Any],
) -> tuple[list[tuple[dict[str, Any], dict[str, Any]]], list[str]]:
    """Resource identification: pick the application EC2 and its PostgreSQL RDS.

    - Identify EC2 instances.
    - Identify PostgreSQL RDS instances.
    - Match the application EC2 with its target RDS.
    - Handle missing resources.
    """
    # Resource identification — collect EC2 instances.
    # Keep only real EC2 objects from the indexed snapshot.
    ec2_list = [e for e in indexed["ec2_instances"] if isinstance(e, dict)]

    # Resource identification — collect PostgreSQL RDS instances.
    # Drop non-objects, then keep databases whose engine is postgres or postgresql.
    rds_list = [r for r in indexed["rds_instances"] if isinstance(r, dict)]
    postgres_rds_list = [r for r in rds_list if _is_postgres_rds(r)]

    # Resource identification — stop when EC2 or PostgreSQL is missing.
    # If either side is absent, record it and return no pairs instead of guessing.
    missing: list[str] = []
    if not ec2_list:
        missing.append("No EC2 instances found in snapshot.")
    if not postgres_rds_list:
        missing.append("No PostgreSQL RDS instances found in snapshot.")
    if missing:
        return [], missing

    # Resource identification — prefer the application EC2.
    # Prefer a server that names its database or is tagged Role=application-server.
    # If no server has those hints, use every EC2 instance in the snapshot.
    app_ec2_list = [
        e
        for e in ec2_list
        if e.get("target_db_endpoint")
        or str((e.get("tags") or {}).get("Role") or "").lower() == "application-server"
    ]
    if not app_ec2_list:
        app_ec2_list = ec2_list

    # Resource identification — match that EC2 to its target RDS.
    pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for ec2 in app_ec2_list:
        target_endpoint = ec2.get("target_db_endpoint")
        # Match 1: target_db_endpoint equals the RDS endpoint.
        matched = [
            rds
            for rds in postgres_rds_list
            if target_endpoint and rds.get("endpoint") == target_endpoint
        ]
        # Match 2: no endpoint was given, so use PostgreSQL databases in the same VPC.
        if not matched and ec2.get("vpc_id"):
            matched = [
                rds
                for rds in postgres_rds_list
                if rds.get("vpc_id") == ec2.get("vpc_id")
            ]
        # Match 3: still unmatched, and only one PostgreSQL database exists, so pair them.
        # Step 2 can then report when that pair is not in the same VPC.
        if not matched and len(postgres_rds_list) == 1:
            matched = postgres_rds_list

        # Resource identification — this EC2 has no PostgreSQL match.
        if not matched:
            missing.append(
                f"Could not match EC2 {ec2.get('instance_id') or 'unknown'} to a PostgreSQL RDS instance."
            )
        for rds in matched:
            pairs.append((ec2, rds))

    return pairs, missing


def _resource_label(resource: dict[str, Any] | None, *keys: str) -> str:
    """Return the first non-empty identifier on a resource, or 'unknown'."""
    if not isinstance(resource, dict):
        return "unknown"
    for key in keys:
        value = resource.get(key)
        if value:
            return str(value)
    return "unknown"


def _vpc_id_of(resource: dict[str, Any] | None) -> str | None:
    """Return a stripped vpc_id, or None when the field is missing or blank."""
    if not isinstance(resource, dict):
        return None
    vpc_id = resource.get("vpc_id")
    if vpc_id is None:
        return None
    text = str(vpc_id).strip()
    return text or None


# =============================================================================
# VPC VALIDATION
# This is the second step. Resource identification has already chosen the pair.
# This only compares ec2["vpc_id"] with rds["vpc_id"]. It does not check IPs.
# =============================================================================
def check_same_vpc(ec2: dict[str, Any], rds: dict[str, Any]) -> dict[str, Any]:
    """VPC validation: are the identified EC2 and RDS in the same VPC?

    Compares ec2["vpc_id"] with rds["vpc_id"] only. It does not look at routes,
    peering, or Transit Gateway. Three outcomes:

    - PASS: both ids exist and are equal.
    - FAIL: both ids exist and differ. Private traffic cannot cross VPCs unless
      something outside this check (VPC peering or a Transit Gateway) connects them.
    - UNKNOWN: either vpc_id is missing or blank. The check does not guess.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    ec2_vpc = _vpc_id_of(ec2)
    rds_vpc = _vpc_id_of(rds)

    missing: list[str] = []
    if ec2_vpc is None:
        missing.append(f"EC2 {ec2_id} has no vpc_id.")
    if rds_vpc is None:
        missing.append(f"RDS {rds_id} has no vpc_id.")
    if missing:
        return {
            "status": "UNKNOWN",
            "same_vpc": None,
            "ec2_vpc_id": ec2_vpc,
            "rds_vpc_id": rds_vpc,
            "evidence": [
                f"[UNKNOWN] Cannot compare VPC membership for EC2 {ec2_id} and RDS {rds_id}."
            ],
            "missing_information": missing,
        }

    if ec2_vpc == rds_vpc:
        return {
            "status": "PASS",
            "same_vpc": True,
            "ec2_vpc_id": ec2_vpc,
            "rds_vpc_id": rds_vpc,
            "evidence": [
                f"[PASS] EC2 {ec2_id} and RDS {rds_id} are in the same VPC ({ec2_vpc})."
            ],
            "missing_information": [],
        }

    return {
        "status": "FAIL",
        "same_vpc": False,
        "ec2_vpc_id": ec2_vpc,
        "rds_vpc_id": rds_vpc,
        "evidence": [
            (
                f"[FAIL] EC2 {ec2_id} is in VPC {ec2_vpc} but RDS {rds_id} is in VPC {rds_vpc}. "
                "Cross-VPC routing (VPC peering or Transit Gateway) would be required."
            )
        ],
        "missing_information": [],
    }


def build_vpc_check_finding(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    check: dict[str, Any],
) -> dict[str, Any]:
    """VPC validation finding: store the same-VPC result from check_same_vpc().

    PASS uses severity INFO. FAIL is a confirmed mismatch. UNKNOWN means a vpc_id
    was missing, so the finding stays a suspicion rather than a verdict.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    status = str(check.get("status") or "UNKNOWN")
    affected_resources = [
        {
            "resource_type": "ec2_instance",
            "resource_id": ec2_id,
            "vpc_id": check.get("ec2_vpc_id"),
        },
        {
            "resource_type": "rds_instance",
            "resource_id": rds_id,
            "vpc_id": check.get("rds_vpc_id"),
        },
    ]

    if status == "PASS":
        vpc_id = check.get("ec2_vpc_id")
        return build_finding(
            scenario_id="EC2_TO_RDS_VPC_CHECK",
            title="EC2 and RDS VPC membership",
            status="PASS",
            severity="INFO",
            confidence=1.0,
            affected_resources=affected_resources,
            evidence=["EC2 and RDS belong to the same VPC."],
            root_cause=f"EC2 {ec2_id} and RDS {rds_id} share VPC {vpc_id}.",
            recommended_fix="No VPC change is required for this pair.",
        )

    if status == "FAIL":
        return build_finding(
            scenario_id="EC2_TO_RDS_VPC_CHECK",
            title="EC2 and RDS VPC membership",
            status="FAIL",
            severity="HIGH",
            confidence=1.0,
            affected_resources=affected_resources,
            evidence=list(check.get("evidence") or []),
            root_cause=(
                f"EC2 {ec2_id} is in VPC {check.get('ec2_vpc_id')} and "
                f"RDS {rds_id} is in VPC {check.get('rds_vpc_id')}."
            ),
            recommended_fix=(
                "Place the EC2 instance and the RDS instance in the same VPC, "
                "or connect the VPCs with peering or a Transit Gateway and the required routes."
            ),
        )

    return build_finding(
        scenario_id="EC2_TO_RDS_VPC_CHECK",
        title="EC2 and RDS VPC membership",
        status="UNKNOWN",
        severity="LOW",
        confidence=0.4,
        affected_resources=affected_resources,
        evidence=list(check.get("evidence") or []),
        root_cause="VPC membership could not be compared because a vpc_id is missing.",
        recommended_fix="Include vpc_id on both the EC2 instance and the RDS instance.",
        missing_information=list(check.get("missing_information") or []),
    )


# =============================================================================
# PRIVATE IP VALIDATION
# This is the third completed check. It is not resource identification
# and it is not VPC validation.
# It checks private_ip, then whether that address sits in the subnet and VPC CIDR.
# =============================================================================
def _classify_ip(value: Any) -> tuple[str, str | None]:
    """Private IP validation: 'missing', 'invalid', or 'valid'."""
    if value is None:
        return "missing", None
    text = str(value).strip()
    if not text:
        return "missing", None
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return "invalid", text
    return "valid", text


def _subnet_id_of(resource: dict[str, Any] | None) -> str | None:
    """Return subnet_id, primary_subnet_id, or the first subnet_ids entry."""
    if not isinstance(resource, dict):
        return None
    for key in ("subnet_id", "primary_subnet_id"):
        value = resource.get(key)
        if value and str(value).strip():
            return str(value).strip()
    subnet_ids = resource.get("subnet_ids")
    if isinstance(subnet_ids, list):
        for subnet_id in subnet_ids:
            if subnet_id and str(subnet_id).strip():
                return str(subnet_id).strip()
    return None


def _evaluate_private_ip(
    role: str,
    resource: dict[str, Any],
    indexed: dict[str, Any],
) -> dict[str, Any]:
    """Private IP validation for one EC2 or RDS resource.

    A missing address is UNKNOWN. An address that is not an IP, or that falls
    outside a known subnet or VPC CIDR, is FAIL. A missing CIDR is recorded
    and does not become a guessed failure.
    """
    label_keys = ("instance_id", "name") if role == "EC2" else ("db_instance_id", "endpoint")
    label = _resource_label(resource, *label_keys)
    state, ip_text = _classify_ip(resource.get("private_ip") if isinstance(resource, dict) else None)

    if state == "missing":
        return {
            "status": "UNKNOWN",
            "ip": None,
            "evidence": [f"[UNKNOWN] {role} {label} has no private IP address."],
            "missing_information": [f"{role} {label} has no private_ip."],
        }
    if state == "invalid":
        return {
            "status": "FAIL",
            "ip": ip_text,
            "evidence": [f"[FAIL] {role} {label} private_ip '{ip_text}' is not a valid IP address."],
            "missing_information": [],
        }

    evidence = [f"[PASS] {role} {label} private IP {ip_text} is valid."]
    missing: list[str] = []
    problems: list[str] = []

    # Placement check 1 — the IP must sit inside the resource subnet CIDR when that CIDR is known.
    subnet_id = _subnet_id_of(resource)
    subnets_by_id = indexed.get("subnets_by_id") if isinstance(indexed, dict) else None
    subnet = subnets_by_id.get(subnet_id) if isinstance(subnets_by_id, dict) and subnet_id else None
    subnet_cidr = subnet.get("cidr_block") if isinstance(subnet, dict) else None
    if not subnet_id:
        missing.append(f"{role} {label} has no subnet id.")
    elif not subnet_cidr or not str(subnet_cidr).strip():
        missing.append(f"{role} {label} subnet {subnet_id} has no cidr_block.")
    elif cidr_contains_ip(subnet_cidr, ip_text):
        evidence.append(f"[PASS] {role} {label} private IP {ip_text} is inside subnet CIDR {subnet_cidr}.")
    else:
        problems.append(
            f"[FAIL] {role} {label} private IP {ip_text} is outside subnet {subnet_id} CIDR {subnet_cidr}."
        )

    # Placement check 2 — the IP must sit inside the VPC CIDR when that CIDR is known.
    vpc_id = _vpc_id_of(resource)
    vpcs_by_id = indexed.get("vpcs_by_id") if isinstance(indexed, dict) else None
    vpc = vpcs_by_id.get(vpc_id) if isinstance(vpcs_by_id, dict) and vpc_id else None
    vpc_cidr = vpc.get("cidr_block") if isinstance(vpc, dict) else None
    if not vpc_id:
        missing.append(f"{role} {label} has no vpc_id.")
    elif not vpc_cidr or not str(vpc_cidr).strip():
        missing.append(f"VPC {vpc_id} has no cidr_block.")
    elif cidr_contains_ip(vpc_cidr, ip_text):
        evidence.append(f"[PASS] {role} {label} private IP {ip_text} is inside VPC CIDR {vpc_cidr}.")
    else:
        problems.append(
            f"[FAIL] {role} {label} private IP {ip_text} is outside VPC {vpc_id} CIDR {vpc_cidr}."
        )

    if problems:
        return {"status": "FAIL", "ip": ip_text, "evidence": problems, "missing_information": missing}
    if missing:
        evidence.append(f"[UNKNOWN] {role} {label} private IP placement could not be fully checked.")
        return {"status": "UNKNOWN", "ip": ip_text, "evidence": evidence, "missing_information": missing}
    return {"status": "PASS", "ip": ip_text, "evidence": evidence, "missing_information": []}


def check_private_ips(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    indexed: dict[str, Any],
) -> dict[str, Any]:
    """Private IP validation for one EC2-RDS pair.

    FAIL wins over UNKNOWN. Both sides must be valid and inside their known
    subnet and VPC CIDRs before the pair is PASS.
    """
    ec2_check = _evaluate_private_ip("EC2", ec2, indexed)
    rds_check = _evaluate_private_ip("RDS", rds, indexed)
    statuses = {ec2_check["status"], rds_check["status"]}
    if "FAIL" in statuses:
        status = "FAIL"
    elif "UNKNOWN" in statuses:
        status = "UNKNOWN"
    else:
        status = "PASS"
    return {
        "status": status,
        "ec2_ip": ec2_check.get("ip"),
        "rds_ip": rds_check.get("ip"),
        "evidence": list(ec2_check.get("evidence") or []) + list(rds_check.get("evidence") or []),
        "missing_information": list(ec2_check.get("missing_information") or [])
        + list(rds_check.get("missing_information") or []),
    }


def build_private_ip_finding(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    check: dict[str, Any],
) -> dict[str, Any]:
    """Private IP validation finding: store the result from check_private_ips()."""
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    status = str(check.get("status") or "UNKNOWN")
    affected_resources = [
        {"resource_type": "ec2_instance", "resource_id": ec2_id, "private_ip": check.get("ec2_ip")},
        {"resource_type": "rds_instance", "resource_id": rds_id, "private_ip": check.get("rds_ip")},
    ]

    if status == "PASS":
        return build_finding(
            scenario_id="EC2_TO_RDS_PRIVATE_IP_CHECK",
            title="EC2 and RDS private IP addresses",
            status="PASS",
            severity="INFO",
            confidence=1.0,
            affected_resources=affected_resources,
            evidence=["EC2 and RDS private IP addresses are valid and belong to their subnet and VPC CIDRs."],
            root_cause=(
                f"EC2 {ec2_id} uses {check.get('ec2_ip')} and RDS {rds_id} uses {check.get('rds_ip')}."
            ),
            recommended_fix="No private IP change is required for this pair.",
        )

    if status == "FAIL":
        fail_evidence = [line for line in (check.get("evidence") or []) if str(line).startswith("[FAIL]")]
        return build_finding(
            scenario_id="EC2_TO_RDS_PRIVATE_IP_CHECK",
            title="EC2 and RDS private IP addresses",
            status="FAIL",
            severity="HIGH",
            confidence=1.0,
            affected_resources=affected_resources,
            evidence=fail_evidence,
            root_cause="A private IP is invalid or falls outside its subnet or VPC CIDR.",
            recommended_fix="Correct the private IP so it is a valid address inside the resource subnet and VPC CIDR.",
            missing_information=list(check.get("missing_information") or []),
        )

    return build_finding(
        scenario_id="EC2_TO_RDS_PRIVATE_IP_CHECK",
        title="EC2 and RDS private IP addresses",
        status="UNKNOWN",
        severity="LOW",
        confidence=0.4,
        affected_resources=affected_resources,
        evidence=list(check.get("evidence") or []),
        root_cause="A private IP or the CIDR needed to place it is missing.",
        recommended_fix="Include private_ip on both resources and the subnet and VPC CIDR blocks in the snapshot.",
        missing_information=list(check.get("missing_information") or []),
    )


# =============================================================================
# SECURITY GROUP VALIDATION — Part 3: EC2 outbound TCP 5432
#
# Part 1 recorded the normalized field names. The egress and ingress checks read
# those fields. build_security_group_finding() stores both results, and
# analyze_snapshot() appends that finding for each EC2-RDS pair.
# The analyzer reads the normalized snapshot. It does not read the JSON file
# and it does not use the raw AWS API names.
#
# AWS API name                  Normalized field used here
# ---------------------------   ----------------------------------------------
# GroupId                       group_id
# IpPermissions                 ingress_rules          (inbound)
# IpPermissionsEgress           egress_rules           (outbound)
# IpProtocol                    protocol               ("tcp", "6", or "-1")
# FromPort / ToPort             from_port / to_port
# UserIdGroupPairs[].GroupId    source_security_group_id     on an ingress rule
#                               destination_security_group_id on an egress rule
# IpRanges[].CidrIp             source_cidr                  on an ingress rule
#                               destination_cidr             on an egress rule
#
# A rule has either a CIDR or a Security Group id. The other field is null.
# index_snapshot() already stores each group under security_groups_by_id[group_id].
#
# Sample attachments (sample_aws_inventory.json):
#   EC2 i-0a1b2c3d4e5f00501  10.0.11.24
#       security_group_ids = ["sg-0a1b2c3d4e5f00401"]  cloudsage-app-sg
#   RDS cloudsage-prod-db    10.0.21.45
#       security_group_ids = ["sg-0a1b2c3d4e5f00402"]  cloudsage-db-sg
#
# Sample rules that matter for TCP 5432:
#   EC2 egress: tcp 5432 toward destination_security_group_id sg-0a1b2c3d4e5f00402
#   RDS ingress: tcp 5432 from source_cidr 10.0.99.0/24
#                source_security_group_id is null, so this is not the EC2 group
#   RDS egress: protocol "-1" (all traffic) to 0.0.0.0/0
# Security Groups are stateful, so this check does not add a return-traffic rule.
# =============================================================================
def _listen_port(rds: dict[str, Any] | None) -> int:
    """Return rds port when it is a TCP port number, otherwise PostgreSQL's 5432."""
    if isinstance(rds, dict):
        port = _safe_int(rds.get("port"))
        if port is not None and 1 <= port <= 65535:
            return port
    return 5432


def _security_group_id_list(resource: dict[str, Any] | None) -> tuple[list[str], bool]:
    """Return (ids, known). known is False when security_group_ids is absent or not a list."""
    if not isinstance(resource, dict) or "security_group_ids" not in resource:
        return [], False
    raw = resource.get("security_group_ids")
    if not isinstance(raw, list):
        return [], False
    return [str(item).strip() for item in raw if item and str(item).strip()], True


def _location_cidrs(
    resource: dict[str, Any] | None,
    indexed: dict[str, Any],
) -> tuple[str | None, str | None]:
    """Return the resource subnet CIDR and VPC CIDR when the index has them."""
    if not isinstance(indexed, dict):
        return None, None
    subnet_id = _subnet_id_of(resource)
    subnets_by_id = indexed.get("subnets_by_id")
    subnet = subnets_by_id.get(subnet_id) if isinstance(subnets_by_id, dict) and subnet_id else None
    subnet_cidr = subnet.get("cidr_block") if isinstance(subnet, dict) else None
    subnet_text = str(subnet_cidr).strip() if subnet_cidr and str(subnet_cidr).strip() else None

    vpc_id = _vpc_id_of(resource)
    vpcs_by_id = indexed.get("vpcs_by_id")
    vpc = vpcs_by_id.get(vpc_id) if isinstance(vpcs_by_id, dict) and vpc_id else None
    vpc_cidr = vpc.get("cidr_block") if isinstance(vpc, dict) else None
    vpc_text = str(vpc_cidr).strip() if vpc_cidr and str(vpc_cidr).strip() else None
    return subnet_text, vpc_text


def _cidr_covers_rds(
    dest_cidr: str,
    rds_ip: str | None,
    subnet_cidr: str | None,
    vpc_cidr: str | None,
) -> bool:
    """True when dest_cidr contains the RDS IP, is every address, or covers the RDS subnet or VPC."""
    if dest_cidr in {"0.0.0.0/0", "::/0"}:
        return True
    if rds_ip and cidr_contains_ip(dest_cidr, rds_ip):
        return True
    try:
        dest_net = ipaddress.ip_network(dest_cidr, strict=False)
    except ValueError:
        return False
    for cidr in (subnet_cidr, vpc_cidr):
        if not cidr:
            continue
        try:
            target = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if dest_net.version == target.version and dest_net.supernet_of(target):
            return True
    return False


def _egress_destination_status(
    rule: dict[str, Any],
    *,
    rds_sg_ids: set[str],
    rds_sg_known: bool,
    rds_ip: str | None,
    subnet_cidr: str | None,
    vpc_cidr: str | None,
) -> str:
    """Return match, unresolved, or no for one egress rule destination.

    A match is a destination_security_group_id on the RDS instance, or a
    destination_cidr that contains the RDS private IP (including 0.0.0.0/0
    and a CIDR that covers the RDS subnet or VPC). A specific CIDR or
    security group cannot be decided when the RDS side of that comparison
    is missing.
    """
    dest_sg = rule.get("destination_security_group_id")
    dest_sg_text = str(dest_sg).strip() if dest_sg else ""
    dest_cidr = rule.get("destination_cidr")
    dest_cidr_text = str(dest_cidr).strip() if dest_cidr else ""

    sg_status = "absent"
    if dest_sg_text:
        if not rds_sg_known:
            sg_status = "unresolved"
        elif dest_sg_text in rds_sg_ids:
            sg_status = "match"
        else:
            sg_status = "no"

    cidr_status = "absent"
    if dest_cidr_text:
        try:
            ipaddress.ip_network(dest_cidr_text, strict=False)
        except ValueError:
            cidr_status = "no"
        else:
            if _cidr_covers_rds(dest_cidr_text, rds_ip, subnet_cidr, vpc_cidr):
                cidr_status = "match"
            elif rds_ip is None:
                cidr_status = "unresolved"
            else:
                cidr_status = "no"

    if sg_status == "match" or cidr_status == "match":
        return "match"
    if sg_status == "unresolved" or cidr_status == "unresolved":
        return "unresolved"
    return "no"


def check_ec2_egress(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    indexed: dict[str, Any],
) -> dict[str, Any]:
    """EC2 outbound validation: can this instance send TCP to the RDS port?

    Looks up each id in ec2["security_group_ids"] and inspects egress_rules.
    A rule allows the path when matches_tcp() and port_in_range() accept it
    and its destination is the RDS security group or a CIDR that reaches the
    RDS private IP. Any one attached group is enough, because security group
    allows are a union. FAIL means every attached group was found and none
    allow the path. UNKNOWN means a group, a rule, or a destination could not be compared.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    port = _listen_port(rds)
    ec2_sg_ids, ec2_sg_known = _security_group_id_list(ec2)

    if not ec2_sg_known or not ec2_sg_ids:
        return {
            "status": "UNKNOWN",
            "port": port,
            "ec2_security_group_ids": ec2_sg_ids,
            "evidence": [
                f"[UNKNOWN] EC2 {ec2_id} has no security_group_ids, so outbound TCP {port} cannot be checked."
            ],
            "missing_information": [f"EC2 {ec2_id} has no security_group_ids."],
        }

    groups_by_id = indexed.get("security_groups_by_id") if isinstance(indexed, dict) else None
    if not isinstance(groups_by_id, dict):
        groups_by_id = {}

    missing: list[str] = []
    attached: list[dict[str, Any]] = []
    for sg_id in ec2_sg_ids:
        group = groups_by_id.get(sg_id)
        if not isinstance(group, dict):
            missing.append(f"EC2 {ec2_id} security group {sg_id} was not found in the snapshot.")
            continue
        attached.append(group)

    if not attached:
        return {
            "status": "UNKNOWN",
            "port": port,
            "ec2_security_group_ids": ec2_sg_ids,
            "evidence": [
                f"[UNKNOWN] Cannot check outbound TCP {port} for EC2 {ec2_id} because its security groups are missing."
            ],
            "missing_information": missing,
        }

    rds_sg_ids, rds_sg_known = _security_group_id_list(rds)
    rds_ip_state, rds_ip = _classify_ip(rds.get("private_ip") if isinstance(rds, dict) else None)
    if rds_ip_state != "valid":
        rds_ip = None
    subnet_cidr, vpc_cidr = _location_cidrs(rds, indexed)

    matched: tuple[str, dict[str, Any]] | None = None
    unresolved: list[str] = []
    for group in attached:
        group_id = str(group.get("group_id") or "")
        rules = group.get("egress_rules")
        if not isinstance(rules, list):
            missing.append(f"Security group {group_id} has no egress_rules.")
            continue
        for rule in rules:
            if not isinstance(rule, dict) or _ingress_rule_incomplete(rule):
                missing.append(f"Security group {group_id} has an incomplete egress rule.")
                continue
            protocol = rule.get("protocol")
            if not matches_tcp(protocol):
                continue
            if not port_in_range(port, rule.get("from_port"), rule.get("to_port"), protocol):
                continue
            destination = _egress_destination_status(
                rule,
                rds_sg_ids=set(rds_sg_ids),
                rds_sg_known=rds_sg_known,
                rds_ip=rds_ip,
                subnet_cidr=subnet_cidr,
                vpc_cidr=vpc_cidr,
            )
            if destination == "match" and matched is None:
                matched = (group_id, rule)
            elif destination == "unresolved":
                dest_sg = rule.get("destination_security_group_id")
                dest_cidr = rule.get("destination_cidr")
                if dest_sg and not rds_sg_known:
                    unresolved.append(
                        f"RDS {rds_id} has no security_group_ids, so destination {dest_sg} could not be checked."
                    )
                elif dest_cidr and rds_ip is None:
                    unresolved.append(
                        f"RDS {rds_id} has no private_ip, so destination CIDR {dest_cidr} could not be checked."
                    )

    if matched is not None:
        group_id, rule = matched
        dest_sg = rule.get("destination_security_group_id")
        dest_cidr = rule.get("destination_cidr")
        if dest_sg and str(dest_sg).strip() in set(rds_sg_ids):
            target = f"RDS security group {str(dest_sg).strip()}"
        else:
            target = f"destination CIDR {str(dest_cidr).strip()}"
        return {
            "status": "PASS",
            "port": port,
            "ec2_security_group_ids": ec2_sg_ids,
            "evidence": [
                f"[PASS] EC2 {ec2_id} security group {group_id} allows outbound TCP {port} to {target}."
            ],
            "missing_information": [],
        }

    if missing or unresolved:
        return {
            "status": "UNKNOWN",
            "port": port,
            "ec2_security_group_ids": ec2_sg_ids,
            "evidence": [
                f"[UNKNOWN] Cannot confirm outbound TCP {port} from EC2 {ec2_id} to RDS {rds_id}."
            ],
            "missing_information": missing + unresolved,
        }

    return {
        "status": "FAIL",
        "port": port,
        "ec2_security_group_ids": ec2_sg_ids,
        "evidence": [
            f"[FAIL] EC2 {ec2_id} has no egress rule allowing TCP {port} to RDS {rds_id}."
        ],
        "missing_information": [],
    }


def _ingress_rule_incomplete(rule: dict[str, Any]) -> bool:
    """True when protocol or the port fields are missing, so the rule cannot be validated."""
    protocol = rule.get("protocol")
    if "protocol" not in rule or protocol is None or not str(protocol).strip():
        return True
    return "from_port" not in rule or "to_port" not in rule


def _ingress_source_status(
    rule: dict[str, Any],
    *,
    ec2_sg_ids: set[str],
    ec2_sg_known: bool,
    ec2_ip: str | None,
) -> str:
    """Return match, unresolved, or no for one ingress rule source.

    A match is a source_security_group_id on the EC2 instance, or a
    source_cidr that contains the EC2 private IP. A source cannot be
    decided when the EC2 side of that comparison is missing or invalid.
    """
    source_sg = rule.get("source_security_group_id")
    source_sg_text = str(source_sg).strip() if source_sg else ""
    source_cidr = rule.get("source_cidr")
    source_cidr_text = str(source_cidr).strip() if source_cidr else ""

    sg_status = "absent"
    if source_sg_text:
        if not ec2_sg_known:
            sg_status = "unresolved"
        elif source_sg_text in ec2_sg_ids:
            sg_status = "match"
        else:
            sg_status = "no"

    cidr_status = "absent"
    if source_cidr_text:
        if ec2_ip and cidr_contains_ip(source_cidr_text, ec2_ip):
            cidr_status = "match"
        elif ec2_ip is None:
            cidr_status = "unresolved"
        else:
            cidr_status = "no"

    if sg_status == "match" or cidr_status == "match":
        return "match"
    if sg_status == "unresolved" or cidr_status == "unresolved":
        return "unresolved"
    return "no"


def check_rds_ingress(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    indexed: dict[str, Any],
) -> dict[str, Any]:
    """RDS inbound validation: can this EC2 instance reach the RDS port?

    Looks up each id in rds["security_group_ids"] and inspects ingress_rules.
    A rule allows the path when matches_tcp() and port_in_range() accept it
    and its source is an EC2 security group or a CIDR that contains the EC2
    private IP. Any one attached group is enough, because security group
    allows are a union. FAIL means every attached group was found and none
    allow the path. UNKNOWN means a group, a rule, or a source could not be compared.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    port = _listen_port(rds)
    ec2_sg_ids, ec2_sg_known = _security_group_id_list(ec2)
    rds_sg_ids, rds_sg_known = _security_group_id_list(rds)
    result_ids = {
        "port": port,
        "ec2_security_group_ids": ec2_sg_ids,
        "rds_security_group_ids": rds_sg_ids,
    }

    if not rds_sg_known or not rds_sg_ids:
        return {
            "status": "UNKNOWN",
            **result_ids,
            "evidence": [
                f"[UNKNOWN] RDS {rds_id} has no security_group_ids, so inbound TCP {port} cannot be checked."
            ],
            "missing_information": [f"RDS {rds_id} has no security_group_ids."],
        }

    groups_by_id = indexed.get("security_groups_by_id") if isinstance(indexed, dict) else None
    if not isinstance(groups_by_id, dict):
        groups_by_id = {}

    missing: list[str] = []
    attached: list[dict[str, Any]] = []
    for sg_id in rds_sg_ids:
        group = groups_by_id.get(sg_id)
        if not isinstance(group, dict):
            missing.append(f"RDS {rds_id} security group {sg_id} was not found in the snapshot.")
            continue
        attached.append(group)

    if not attached:
        return {
            "status": "UNKNOWN",
            **result_ids,
            "evidence": [
                f"[UNKNOWN] Cannot check inbound TCP {port} for RDS {rds_id} because its security groups are missing."
            ],
            "missing_information": missing,
        }

    ip_state, ip_text = _classify_ip(ec2.get("private_ip") if isinstance(ec2, dict) else None)
    ec2_ip = ip_text if ip_state == "valid" else None

    matched: tuple[str, dict[str, Any]] | None = None
    unresolved: list[str] = []
    for group in attached:
        group_id = str(group.get("group_id") or "")
        rules = group.get("ingress_rules")
        if not isinstance(rules, list):
            missing.append(f"Security group {group_id} has no ingress_rules.")
            continue
        for rule in rules:
            if not isinstance(rule, dict) or _ingress_rule_incomplete(rule):
                missing.append(f"Security group {group_id} has an incomplete ingress rule.")
                continue
            protocol = rule.get("protocol")
            if not matches_tcp(protocol):
                continue
            if not port_in_range(port, rule.get("from_port"), rule.get("to_port"), protocol):
                continue
            source = _ingress_source_status(
                rule,
                ec2_sg_ids=set(ec2_sg_ids),
                ec2_sg_known=ec2_sg_known,
                ec2_ip=ec2_ip,
            )
            if source == "match" and matched is None:
                matched = (group_id, rule)
            elif source == "unresolved":
                source_sg = rule.get("source_security_group_id")
                source_cidr = rule.get("source_cidr")
                if source_sg and not ec2_sg_known:
                    unresolved.append(
                        f"EC2 {ec2_id} has no security_group_ids, so source {source_sg} could not be checked."
                    )
                elif source_cidr and ec2_ip is None:
                    if ip_state == "invalid":
                        unresolved.append(
                            f"EC2 {ec2_id} private_ip '{ip_text}' is not a valid IP address, "
                            f"so source CIDR {source_cidr} could not be checked."
                        )
                    else:
                        unresolved.append(
                            f"EC2 {ec2_id} has no private_ip, so source CIDR {source_cidr} could not be checked."
                        )

    if matched is not None:
        group_id, rule = matched
        source_sg = rule.get("source_security_group_id")
        source_cidr = rule.get("source_cidr")
        if source_sg and str(source_sg).strip() in set(ec2_sg_ids):
            origin = f"EC2 security group {str(source_sg).strip()}"
        else:
            origin = f"source CIDR {str(source_cidr).strip()}"
        return {
            "status": "PASS",
            **result_ids,
            "evidence": [
                f"[PASS] RDS {rds_id} security group {group_id} allows inbound TCP {port} from {origin}."
            ],
            "missing_information": [],
        }

    if missing or unresolved:
        return {
            "status": "UNKNOWN",
            **result_ids,
            "evidence": [
                f"[UNKNOWN] Cannot confirm inbound TCP {port} to RDS {rds_id} from EC2 {ec2_id}."
            ],
            "missing_information": missing + unresolved,
        }

    return {
        "status": "FAIL",
        **result_ids,
        "evidence": [
            f"[FAIL] RDS {rds_id} has no ingress rule allowing TCP {port} from EC2 {ec2_id}."
        ],
        "missing_information": [],
    }


def build_security_group_finding(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    egress_check: dict[str, Any],
    ingress_check: dict[str, Any],
) -> dict[str, Any]:
    """Security group finding: store outbound and inbound results together.

    Both sides must be PASS. FAIL on either side is a confirmed block.
    UNKNOWN is used only when neither side is a confirmed block and a group,
    rule, or address could not be compared.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    egress_status = str(egress_check.get("status") or "UNKNOWN")
    ingress_status = str(ingress_check.get("status") or "UNKNOWN")
    if "FAIL" in {egress_status, ingress_status}:
        status = "FAIL"
    elif egress_status == "PASS" and ingress_status == "PASS":
        status = "PASS"
    else:
        status = "UNKNOWN"
    port = egress_check.get("port") or ingress_check.get("port") or 5432
    evidence = list(egress_check.get("evidence") or []) + list(ingress_check.get("evidence") or [])
    missing = list(egress_check.get("missing_information") or []) + list(
        ingress_check.get("missing_information") or []
    )
    affected_resources = [
        {
            "resource_type": "ec2_instance",
            "resource_id": ec2_id,
            "security_group_ids": list(egress_check.get("ec2_security_group_ids") or []),
        },
        {
            "resource_type": "rds_instance",
            "resource_id": rds_id,
            "security_group_ids": list(ingress_check.get("rds_security_group_ids") or []),
        },
    ]

    if status == "PASS":
        return build_finding(
            scenario_id="EC2_TO_RDS_SECURITY_GROUP_CHECK",
            title="EC2 to RDS security groups",
            status="PASS",
            severity="INFO",
            confidence=1.0,
            affected_resources=affected_resources,
            evidence=["EC2 outbound and RDS inbound security groups allow TCP to the database port."],
            root_cause=f"EC2 {ec2_id} can send TCP {port} and RDS {rds_id} can receive it.",
            recommended_fix="No security group change is required for this pair.",
        )

    if status == "FAIL":
        if egress_status == "FAIL" and ingress_status == "FAIL":
            root_cause = f"EC2 {ec2_id} outbound and RDS {rds_id} inbound both block TCP {port}."
            recommended_fix = (
                f"Allow TCP {port} out of the EC2 security group toward the RDS security group or address, "
                f"and allow TCP {port} into the RDS security group from the EC2 security group or private IP."
            )
        elif egress_status == "FAIL":
            root_cause = f"EC2 {ec2_id} has no outbound rule allowing TCP {port} to RDS {rds_id}."
            recommended_fix = (
                f"Add an egress rule on the EC2 security group for TCP {port} "
                "to the RDS security group or to a CIDR that contains the RDS private IP."
            )
        else:
            root_cause = f"RDS {rds_id} has no inbound rule allowing TCP {port} from EC2 {ec2_id}."
            recommended_fix = (
                f"Add an ingress rule on the RDS security group for TCP {port} "
                "from the EC2 security group or from a CIDR that contains the EC2 private IP."
            )
        return build_finding(
            scenario_id="EC2_TO_RDS_SECURITY_GROUP_CHECK",
            title="EC2 to RDS security groups",
            status="FAIL",
            severity="HIGH",
            confidence=1.0,
            affected_resources=affected_resources,
            evidence=evidence,
            root_cause=root_cause,
            recommended_fix=recommended_fix,
            missing_information=missing,
        )

    return build_finding(
        scenario_id="EC2_TO_RDS_SECURITY_GROUP_CHECK",
        title="EC2 to RDS security groups",
        status="UNKNOWN",
        severity="LOW",
        confidence=0.4,
        affected_resources=affected_resources,
        evidence=evidence,
        root_cause="Security group membership or a rule could not be fully compared.",
        recommended_fix=(
            "Include security_group_ids, complete ingress and egress rules, "
            "and the EC2 private IP in the snapshot."
        ),
        missing_information=missing,
    )


# =============================================================================
# NACL ASSOCIATION — Task 2
#
# A Network ACL (NACL) is the subnet firewall. It is separate from a Security
# Group. The EC2 instance does not carry a NACL id. It carries a subnet id, and
# that subnet points at one NACL. The RDS instance works the same way.
#
# index_snapshot() already stored that link as nacl_by_subnet[subnet_id].
# This function only finds the two NACLs. check_ec2_nacl_outbound() then asks
# whether the EC2 subnet NACL lets the database request leave toward RDS.
# =============================================================================
def identify_subnet_nacls(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    indexed: dict[str, Any],
) -> dict[str, Any]:
    """Find the NACL on the EC2 subnet and the NACL on the RDS subnet.

    PASS means both subnets have a NACL in the snapshot. UNKNOWN means a subnet
    id is missing, or that subnet has no NACL. This does not inspect NACL rules.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    # EC2 uses subnet_id. RDS uses primary_subnet_id when subnet_id is absent.
    ec2_subnet_id = _subnet_id_of(ec2)
    rds_subnet_id = _subnet_id_of(rds)
    nacl_by_subnet = indexed.get("nacl_by_subnet") if isinstance(indexed, dict) else None
    if not isinstance(nacl_by_subnet, dict):
        nacl_by_subnet = {}

    missing: list[str] = []
    evidence: list[str] = []
    ec2_nacl = _nacl_for_subnet("EC2", ec2_id, ec2_subnet_id, nacl_by_subnet, missing, evidence)
    rds_nacl = _nacl_for_subnet("RDS", rds_id, rds_subnet_id, nacl_by_subnet, missing, evidence)

    return {
        "status": "PASS" if not missing else "UNKNOWN",
        "ec2_subnet_id": ec2_subnet_id,
        "rds_subnet_id": rds_subnet_id,
        "ec2_nacl": ec2_nacl,
        "rds_nacl": rds_nacl,
        "evidence": evidence,
        "missing_information": missing,
    }


def _nacl_for_subnet(
    role: str,
    label: str,
    subnet_id: str | None,
    nacl_by_subnet: dict[str, Any],
    missing: list[str],
    evidence: list[str],
) -> dict[str, Any] | None:
    """Look up one subnet's NACL and record a plain-language result."""
    if not subnet_id:
        missing.append(f"{role} {label} has no subnet id, so its Network ACL cannot be found.")
        evidence.append(f"[UNKNOWN] {role} {label} has no subnet, so its Network ACL cannot be found.")
        return None

    nacl = nacl_by_subnet.get(subnet_id)
    if not isinstance(nacl, dict):
        missing.append(f"{role} {label} subnet {subnet_id} has no Network ACL in the snapshot.")
        evidence.append(
            f"[UNKNOWN] Subnet {subnet_id} ({role} {label}) has no Network ACL in the snapshot."
        )
        return None

    nacl_id = str(nacl.get("network_acl_id") or "unknown")
    nacl_name = str(nacl.get("name") or nacl_id)
    evidence.append(
        f"[PASS] {role} {label} is in subnet {subnet_id}, protected by Network ACL {nacl_id} ({nacl_name})."
    )
    return nacl


# =============================================================================
# NACL FORWARD PATH — Task 3: EC2 subnet outbound TCP 5432
#
# The application on EC2 sends a request to PostgreSQL. Before that packet can
# leave the EC2 subnet, the subnet Network ACL must allow it.
#
# "Outbound" here means egress=true on the EC2 subnet NACL. The destination is
# the RDS private IP, and the port is the database port (usually 5432).
# The lowest rule number is checked first. An allow lets the packet through.
# A deny, or no matching allow, blocks it. This does not check the RDS NACL
# and it does not check the reply traffic.
# =============================================================================
def check_ec2_nacl_outbound(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    indexed: dict[str, Any],
) -> dict[str, Any]:
    """Can the EC2 subnet NACL send TCP to the RDS address on the database port?

    PASS means an allow rule matches. FAIL means a deny rule matches, or no
    allow matches and the NACL's default deny applies. UNKNOWN means the EC2
    NACL or the RDS private IP is missing, so the rules cannot be judged.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    port = _listen_port(rds)
    associations = identify_subnet_nacls(ec2, rds, indexed)
    ec2_nacl = associations.get("ec2_nacl")
    nacl_id = str(ec2_nacl.get("network_acl_id") or "unknown") if isinstance(ec2_nacl, dict) else None

    # The RDS NACL is not needed for this direction. Keep only EC2 lookup gaps.
    missing = [
        item
        for item in (associations.get("missing_information") or [])
        if str(item).startswith("EC2 ")
    ]
    if not isinstance(ec2_nacl, dict):
        return {
            "status": "UNKNOWN",
            "port": port,
            "ec2_nacl_id": nacl_id,
            "evidence": [
                f"[UNKNOWN] Cannot check outbound TCP {port} from EC2 {ec2_id} because its subnet Network ACL was not found."
            ],
            "missing_information": missing or [f"EC2 {ec2_id} has no Network ACL."],
        }

    # The outbound rule is aimed at the database address. Without that address
    # we cannot tell which CIDR rule would match.
    ip_state, rds_ip = _classify_ip(rds.get("private_ip") if isinstance(rds, dict) else None)
    if ip_state != "valid" or not rds_ip:
        if ip_state == "invalid":
            gap = f"RDS {rds_id} private_ip '{rds_ip}' is not a valid IP address."
        else:
            gap = f"RDS {rds_id} has no private_ip."
        return {
            "status": "UNKNOWN",
            "port": port,
            "ec2_nacl_id": nacl_id,
            "evidence": [
                f"[UNKNOWN] Cannot check outbound TCP {port} from EC2 {ec2_id} to RDS {rds_id} because the RDS address is missing or invalid."
            ],
            "missing_information": [gap],
        }

    # egress=True selects rules for traffic leaving the EC2 subnet.
    decision = evaluate_nacl_tcp_range(
        ec2_nacl,
        egress=True,
        peer_cidr_or_ip=rds_ip,
        port_start=port,
        port_end=port,
    )
    nacl_status = str(decision.get("status") or "UNKNOWN")
    reason = str(decision.get("reason") or "The Network ACL rule result was empty.")

    if nacl_status == "ALLOWED":
        return {
            "status": "PASS",
            "port": port,
            "ec2_nacl_id": nacl_id,
            "evidence": [
                f"[PASS] EC2 subnet Network ACL {nacl_id} allows outbound TCP {port} to RDS {rds_id} at {rds_ip}. {reason}"
            ],
            "missing_information": [],
        }
    if nacl_status in {"DENIED", "IMPLICIT_DENY"}:
        return {
            "status": "FAIL",
            "port": port,
            "ec2_nacl_id": nacl_id,
            "evidence": [
                f"[FAIL] EC2 subnet Network ACL {nacl_id} blocks outbound TCP {port} to RDS {rds_id} at {rds_ip}. {reason}"
            ],
            "missing_information": [],
        }
    return {
        "status": "UNKNOWN",
        "port": port,
        "ec2_nacl_id": nacl_id,
        "evidence": [
            f"[UNKNOWN] EC2 subnet Network ACL {nacl_id} could not be evaluated for outbound TCP {port}. {reason}"
        ],
        "missing_information": [reason],
    }


# =============================================================================
# NACL FORWARD PATH — Task 4: RDS subnet inbound TCP 5432
#
# The request has left the EC2 subnet (Task 3). Now it arrives at the RDS
# subnet. Before the database can see it, the RDS subnet Network ACL must allow
# it in.
#
# "Inbound" here means egress=false on the RDS subnet NACL. The source is the
# EC2 private IP, and the port is the database port (usually 5432).
# Same rules as Task 3: lowest rule number first, allow lets it in, deny or no
# matching allow blocks it. This does not check the reply traffic.
# =============================================================================
def check_rds_nacl_inbound(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    indexed: dict[str, Any],
) -> dict[str, Any]:
    """Can the RDS subnet NACL receive TCP from the EC2 address on the database port?

    PASS means an allow rule matches. FAIL means a deny rule matches, or no
    allow matches and the NACL's default deny applies. UNKNOWN means the RDS
    NACL or the EC2 private IP is missing, so the rules cannot be judged.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    port = _listen_port(rds)
    associations = identify_subnet_nacls(ec2, rds, indexed)
    rds_nacl = associations.get("rds_nacl")
    nacl_id = str(rds_nacl.get("network_acl_id") or "unknown") if isinstance(rds_nacl, dict) else None

    # The EC2 NACL is not needed for this direction. Keep only RDS lookup gaps.
    missing = [
        item
        for item in (associations.get("missing_information") or [])
        if str(item).startswith("RDS ")
    ]
    if not isinstance(rds_nacl, dict):
        return {
            "status": "UNKNOWN",
            "port": port,
            "rds_nacl_id": nacl_id,
            "evidence": [
                f"[UNKNOWN] Cannot check inbound TCP {port} to RDS {rds_id} because its subnet Network ACL was not found."
            ],
            "missing_information": missing or [f"RDS {rds_id} has no Network ACL."],
        }

    # The inbound rule is aimed at the sender. Without the EC2 address we
    # cannot tell which CIDR rule would match.
    ip_state, ec2_ip = _classify_ip(ec2.get("private_ip") if isinstance(ec2, dict) else None)
    if ip_state != "valid" or not ec2_ip:
        if ip_state == "invalid":
            gap = f"EC2 {ec2_id} private_ip '{ec2_ip}' is not a valid IP address."
        else:
            gap = f"EC2 {ec2_id} has no private_ip."
        return {
            "status": "UNKNOWN",
            "port": port,
            "rds_nacl_id": nacl_id,
            "evidence": [
                f"[UNKNOWN] Cannot check inbound TCP {port} to RDS {rds_id} from EC2 {ec2_id} because the EC2 address is missing or invalid."
            ],
            "missing_information": [gap],
        }

    # egress=False selects rules for traffic entering the RDS subnet.
    decision = evaluate_nacl_tcp_range(
        rds_nacl,
        egress=False,
        peer_cidr_or_ip=ec2_ip,
        port_start=port,
        port_end=port,
    )
    nacl_status = str(decision.get("status") or "UNKNOWN")
    reason = str(decision.get("reason") or "The Network ACL rule result was empty.")

    if nacl_status == "ALLOWED":
        return {
            "status": "PASS",
            "port": port,
            "rds_nacl_id": nacl_id,
            "evidence": [
                f"[PASS] RDS subnet Network ACL {nacl_id} allows inbound TCP {port} from EC2 {ec2_id} at {ec2_ip}. {reason}"
            ],
            "missing_information": [],
        }
    if nacl_status in {"DENIED", "IMPLICIT_DENY"}:
        return {
            "status": "FAIL",
            "port": port,
            "rds_nacl_id": nacl_id,
            "evidence": [
                f"[FAIL] RDS subnet Network ACL {nacl_id} blocks inbound TCP {port} from EC2 {ec2_id} at {ec2_ip}. {reason}"
            ],
            "missing_information": [],
        }
    return {
        "status": "UNKNOWN",
        "port": port,
        "rds_nacl_id": nacl_id,
        "evidence": [
            f"[UNKNOWN] RDS subnet Network ACL {nacl_id} could not be evaluated for inbound TCP {port}. {reason}"
        ],
        "missing_information": [reason],
    }


# =============================================================================
# NACL RETURN PATH — Task 5: RDS subnet outbound reply on ports 1024-65535
#
# The database has received the request and now sends the answer back to the
# EC2 instance. A Network ACL is stateless: it does not remember that the
# request was allowed in, so the reply must be allowed out on its own.
#
# The reply does not leave from port 5432 toward 5432. It goes back to the
# temporary port the EC2 client opened, which is somewhere in 1024-65535
# (the "ephemeral" range). So the RDS subnet NACL must allow that whole range
# outbound (egress=true) toward the EC2 private IP.
#
# A rule that allows only part of the range (for example 1024-2000) is not
# enough, because the client may use any port in the range.
# =============================================================================
def check_rds_nacl_outbound_response(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    indexed: dict[str, Any],
) -> dict[str, Any]:
    """Can the RDS subnet NACL send the reply back to EC2 on the ephemeral ports?

    PASS means an allow rule covers all of 1024-65535. FAIL means a deny rule
    matches, or no single allow covers the range. UNKNOWN means the RDS NACL or
    the EC2 private IP is missing, so the rules cannot be judged.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    start, end = EPHEMERAL_PORT_START, EPHEMERAL_PORT_END
    associations = identify_subnet_nacls(ec2, rds, indexed)
    rds_nacl = associations.get("rds_nacl")
    nacl_id = str(rds_nacl.get("network_acl_id") or "unknown") if isinstance(rds_nacl, dict) else None

    # The EC2 NACL is not needed for this direction. Keep only RDS lookup gaps.
    missing = [
        item
        for item in (associations.get("missing_information") or [])
        if str(item).startswith("RDS ")
    ]
    if not isinstance(rds_nacl, dict):
        return {
            "status": "UNKNOWN",
            "ephemeral_ports": [start, end],
            "rds_nacl_id": nacl_id,
            "evidence": [
                f"[UNKNOWN] Cannot check the reply from RDS {rds_id} on ports {start}-{end} because its subnet Network ACL was not found."
            ],
            "missing_information": missing or [f"RDS {rds_id} has no Network ACL."],
        }

    # The reply is aimed at the EC2 address. Without it we cannot tell which
    # CIDR rule would match.
    ip_state, ec2_ip = _classify_ip(ec2.get("private_ip") if isinstance(ec2, dict) else None)
    if ip_state != "valid" or not ec2_ip:
        if ip_state == "invalid":
            gap = f"EC2 {ec2_id} private_ip '{ec2_ip}' is not a valid IP address."
        else:
            gap = f"EC2 {ec2_id} has no private_ip."
        return {
            "status": "UNKNOWN",
            "ephemeral_ports": [start, end],
            "rds_nacl_id": nacl_id,
            "evidence": [
                f"[UNKNOWN] Cannot check the reply from RDS {rds_id} to EC2 {ec2_id} because the EC2 address is missing or invalid."
            ],
            "missing_information": [gap],
        }

    # egress=True selects rules for traffic leaving the RDS subnet.
    decision = evaluate_nacl_tcp_range(
        rds_nacl,
        egress=True,
        peer_cidr_or_ip=ec2_ip,
        port_start=start,
        port_end=end,
    )
    nacl_status = str(decision.get("status") or "UNKNOWN")
    reason = str(decision.get("reason") or "The Network ACL rule result was empty.")

    if nacl_status == "ALLOWED":
        return {
            "status": "PASS",
            "ephemeral_ports": [start, end],
            "rds_nacl_id": nacl_id,
            "evidence": [
                f"[PASS] RDS subnet Network ACL {nacl_id} allows the reply to EC2 {ec2_id} at {ec2_ip} on ports {start}-{end}. {reason}"
            ],
            "missing_information": [],
        }
    if nacl_status in {"DENIED", "IMPLICIT_DENY"}:
        return {
            "status": "FAIL",
            "ephemeral_ports": [start, end],
            "rds_nacl_id": nacl_id,
            "evidence": [
                f"[FAIL] RDS subnet Network ACL {nacl_id} blocks the reply to EC2 {ec2_id} at {ec2_ip} on ports {start}-{end}. {reason}"
            ],
            "missing_information": [],
        }
    return {
        "status": "UNKNOWN",
        "ephemeral_ports": [start, end],
        "rds_nacl_id": nacl_id,
        "evidence": [
            f"[UNKNOWN] RDS subnet Network ACL {nacl_id} could not be evaluated for the reply on ports {start}-{end}. {reason}"
        ],
        "missing_information": [reason],
    }


# =============================================================================
# NACL RETURN PATH — Task 6: EC2 subnet inbound reply on ports 1024-65535
#
# The database reply has left the RDS subnet (Task 5). Now it arrives back at
# the EC2 subnet. A Network ACL is stateless, so the EC2 subnet NACL does not
# remember that the request went out. The reply must be allowed in on its own.
#
# The reply is addressed to the temporary port the EC2 client opened, which is
# somewhere in 1024-65535 (the "ephemeral" range). So the EC2 subnet NACL must
# allow that whole range inbound (egress=false) from the RDS private IP.
#
# A rule that allows only part of the range is not enough, because the client
# may use any port in the range. If this rule is missing, the request reaches
# the database and the answer is silently dropped, so the app just times out.
# =============================================================================
def check_ec2_nacl_inbound_response(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    indexed: dict[str, Any],
) -> dict[str, Any]:
    """Can the EC2 subnet NACL receive the reply from RDS on the ephemeral ports?

    PASS means an allow rule covers all of 1024-65535. FAIL means a deny rule
    matches, or no single allow covers the range. UNKNOWN means the EC2 NACL or
    the RDS private IP is missing, so the rules cannot be judged.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    start, end = EPHEMERAL_PORT_START, EPHEMERAL_PORT_END
    associations = identify_subnet_nacls(ec2, rds, indexed)
    ec2_nacl = associations.get("ec2_nacl")
    nacl_id = str(ec2_nacl.get("network_acl_id") or "unknown") if isinstance(ec2_nacl, dict) else None

    # The RDS NACL is not needed for this direction. Keep only EC2 lookup gaps.
    missing = [
        item
        for item in (associations.get("missing_information") or [])
        if str(item).startswith("EC2 ")
    ]
    if not isinstance(ec2_nacl, dict):
        return {
            "status": "UNKNOWN",
            "ephemeral_ports": [start, end],
            "ec2_nacl_id": nacl_id,
            "evidence": [
                f"[UNKNOWN] Cannot check the reply into EC2 {ec2_id} on ports {start}-{end} because its subnet Network ACL was not found."
            ],
            "missing_information": missing or [f"EC2 {ec2_id} has no Network ACL."],
        }

    # The reply comes from the database address. Without it we cannot tell
    # which CIDR rule would match.
    ip_state, rds_ip = _classify_ip(rds.get("private_ip") if isinstance(rds, dict) else None)
    if ip_state != "valid" or not rds_ip:
        if ip_state == "invalid":
            gap = f"RDS {rds_id} private_ip '{rds_ip}' is not a valid IP address."
        else:
            gap = f"RDS {rds_id} has no private_ip."
        return {
            "status": "UNKNOWN",
            "ephemeral_ports": [start, end],
            "ec2_nacl_id": nacl_id,
            "evidence": [
                f"[UNKNOWN] Cannot check the reply from RDS {rds_id} into EC2 {ec2_id} because the RDS address is missing or invalid."
            ],
            "missing_information": [gap],
        }

    # egress=False selects rules for traffic entering the EC2 subnet.
    decision = evaluate_nacl_tcp_range(
        ec2_nacl,
        egress=False,
        peer_cidr_or_ip=rds_ip,
        port_start=start,
        port_end=end,
    )
    nacl_status = str(decision.get("status") or "UNKNOWN")
    reason = str(decision.get("reason") or "The Network ACL rule result was empty.")

    if nacl_status == "ALLOWED":
        return {
            "status": "PASS",
            "ephemeral_ports": [start, end],
            "ec2_nacl_id": nacl_id,
            "evidence": [
                f"[PASS] EC2 subnet Network ACL {nacl_id} allows the reply from RDS {rds_id} at {rds_ip} on ports {start}-{end}. {reason}"
            ],
            "missing_information": [],
        }
    if nacl_status in {"DENIED", "IMPLICIT_DENY"}:
        return {
            "status": "FAIL",
            "ephemeral_ports": [start, end],
            "ec2_nacl_id": nacl_id,
            "evidence": [
                f"[FAIL] EC2 subnet Network ACL {nacl_id} blocks the reply from RDS {rds_id} at {rds_ip} on ports {start}-{end}. {reason}"
            ],
            "missing_information": [],
        }
    return {
        "status": "UNKNOWN",
        "ephemeral_ports": [start, end],
        "ec2_nacl_id": nacl_id,
        "evidence": [
            f"[UNKNOWN] EC2 subnet Network ACL {nacl_id} could not be evaluated for the reply on ports {start}-{end}. {reason}"
        ],
        "missing_information": [reason],
    }


# =============================================================================
# NACL PATH — combine the four directions
#
# One database connection crosses two subnet firewalls, and because a Network
# ACL is stateless, each firewall is checked twice: once for the request and
# once for the reply.
#
#   Request (forward path, TCP 5432)
#     1. EC2 subnet NACL, outbound  -> may the request leave EC2's subnet?
#     2. RDS subnet NACL, inbound   -> may the request enter RDS's subnet?
#   Reply (return path, ports 1024-65535)
#     3. RDS subnet NACL, outbound  -> may the answer leave RDS's subnet?
#     4. EC2 subnet NACL, inbound   -> may the answer enter EC2's subnet?
#
# The connection works only when all four allow it. If any one blocks it, the
# connection fails, even when the other three are fine.
# =============================================================================
def _combine_nacl_statuses(statuses: list[str]) -> str:
    """Combine direction results: FAIL wins, then UNKNOWN, otherwise PASS.

    A confirmed block matters more than a missing piece of information. Only
    when every direction is PASS is the whole path PASS.
    """
    if "FAIL" in statuses:
        return "FAIL"
    if all(status == "PASS" for status in statuses):
        return "PASS"
    return "UNKNOWN"


def check_nacl_path(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    indexed: dict[str, Any],
) -> dict[str, Any]:
    """Run all four NACL direction checks and decide whether the path is open.

    PASS means all four directions are allowed. FAIL means at least one
    direction is blocked. UNKNOWN means none is blocked, but at least one could
    not be judged because a NACL, subnet, or private IP is missing.

    Each direction is kept in the result so a later finding can say exactly
    which one blocked the connection.
    """
    # Request: EC2 subnet out, then RDS subnet in.
    ec2_outbound = check_ec2_nacl_outbound(ec2, rds, indexed)
    rds_inbound = check_rds_nacl_inbound(ec2, rds, indexed)
    # Reply: RDS subnet out, then EC2 subnet in.
    rds_outbound_reply = check_rds_nacl_outbound_response(ec2, rds, indexed)
    ec2_inbound_reply = check_ec2_nacl_inbound_response(ec2, rds, indexed)

    forward_status = _combine_nacl_statuses(
        [str(ec2_outbound.get("status")), str(rds_inbound.get("status"))]
    )
    return_status = _combine_nacl_statuses(
        [str(rds_outbound_reply.get("status")), str(ec2_inbound_reply.get("status"))]
    )
    status = _combine_nacl_statuses([forward_status, return_status])

    results = [ec2_outbound, rds_inbound, rds_outbound_reply, ec2_inbound_reply]
    evidence: list[str] = []
    missing: list[str] = []
    for result in results:
        evidence.extend(result.get("evidence") or [])
        for item in result.get("missing_information") or []:
            # The same missing NACL or IP can stop several directions. Say it once.
            if item not in missing:
                missing.append(item)

    return {
        "status": status,
        "port": ec2_outbound.get("port"),
        "ephemeral_ports": rds_outbound_reply.get("ephemeral_ports"),
        "ec2_nacl_id": ec2_outbound.get("ec2_nacl_id"),
        "rds_nacl_id": rds_inbound.get("rds_nacl_id"),
        "forward_path": {
            "status": forward_status,
            "ec2_outbound": ec2_outbound,
            "rds_inbound": rds_inbound,
        },
        "return_path": {
            "status": return_status,
            "rds_outbound": rds_outbound_reply,
            "ec2_inbound": ec2_inbound_reply,
        },
        "evidence": evidence,
        "missing_information": missing,
    }


def build_nacl_finding(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    check: dict[str, Any],
) -> dict[str, Any]:
    """NACL finding: store the four-direction result from check_nacl_path().

    PASS means the request and the reply are both allowed. FAIL means at least
    one direction is blocked. UNKNOWN means a subnet, NACL, or private IP was
    missing, so the path could not be fully judged.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    status = str(check.get("status") or "UNKNOWN")
    port = check.get("port") or 5432
    ephemeral = check.get("ephemeral_ports") or [EPHEMERAL_PORT_START, EPHEMERAL_PORT_END]
    ephemeral_label = f"{ephemeral[0]}-{ephemeral[1]}"
    forward = check.get("forward_path") if isinstance(check.get("forward_path"), dict) else {}
    return_path = check.get("return_path") if isinstance(check.get("return_path"), dict) else {}
    forward_status = str(forward.get("status") or "UNKNOWN")
    return_status = str(return_path.get("status") or "UNKNOWN")
    evidence = list(check.get("evidence") or [])
    missing = list(check.get("missing_information") or [])
    affected_resources = [
        {
            "resource_type": "ec2_instance",
            "resource_id": ec2_id,
            "network_acl_id": check.get("ec2_nacl_id"),
        },
        {
            "resource_type": "rds_instance",
            "resource_id": rds_id,
            "network_acl_id": check.get("rds_nacl_id"),
        },
    ]

    if status == "PASS":
        return build_finding(
            scenario_id="EC2_TO_RDS_NACL_CHECK",
            title="EC2 to RDS Network ACLs",
            status="PASS",
            severity="INFO",
            confidence=1.0,
            affected_resources=affected_resources,
            evidence=[
                (
                    f"The EC2 and RDS subnet Network ACLs allow the request on TCP {port} "
                    f"and the reply on ports {ephemeral_label}."
                )
            ],
            root_cause=(
                f"EC2 {ec2_id} and RDS {rds_id} can exchange TCP {port} through their subnet Network ACLs, "
                f"including the reply on ports {ephemeral_label}."
            ),
            recommended_fix="No Network ACL change is required for this pair.",
        )

    if status == "FAIL":
        fail_evidence = [line for line in evidence if str(line).startswith("[FAIL]")]
        if forward_status == "FAIL" and return_status == "FAIL":
            root_cause = (
                f"The Network ACLs block both the request on TCP {port} and the reply on ports {ephemeral_label} "
                f"between EC2 {ec2_id} and RDS {rds_id}."
            )
            recommended_fix = (
                f"Allow TCP {port} on the forward path (EC2 subnet outbound and RDS subnet inbound) "
                f"and ports {ephemeral_label} on the return path (RDS subnet outbound and EC2 subnet inbound)."
            )
        elif forward_status == "FAIL":
            root_cause = (
                f"A subnet Network ACL blocks the request on TCP {port} between EC2 {ec2_id} and RDS {rds_id}."
            )
            recommended_fix = (
                f"Allow TCP {port} out of the EC2 subnet Network ACL toward the RDS address, "
                "and allow TCP {port} into the RDS subnet Network ACL from the EC2 address."
            )
        else:
            root_cause = (
                f"A subnet Network ACL blocks the reply on ports {ephemeral_label} "
                f"between RDS {rds_id} and EC2 {ec2_id}."
            )
            recommended_fix = (
                f"Allow ports {ephemeral_label} out of the RDS subnet Network ACL toward the EC2 address, "
                "and allow ports {ephemeral_label} into the EC2 subnet Network ACL from the RDS address."
            )
        return build_finding(
            scenario_id="EC2_TO_RDS_NACL_CHECK",
            title="EC2 to RDS Network ACLs",
            status="FAIL",
            severity="HIGH",
            confidence=1.0,
            affected_resources=affected_resources,
            evidence=fail_evidence or evidence,
            root_cause=root_cause,
            recommended_fix=recommended_fix,
            missing_information=missing,
        )

    return build_finding(
        scenario_id="EC2_TO_RDS_NACL_CHECK",
        title="EC2 to RDS Network ACLs",
        status="UNKNOWN",
        severity="LOW",
        confidence=0.4,
        affected_resources=affected_resources,
        evidence=evidence,
        root_cause="A subnet, Network ACL, or private IP needed for the NACL path was missing.",
        recommended_fix=(
            "Include subnet ids, Network ACL associations, complete NACL entries, "
            "and private IP addresses for both the EC2 instance and the RDS instance."
        ),
        missing_information=missing,
    )


def build_flow_logs_finding(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    check: dict[str, Any],
) -> dict[str, Any]:
    """Flow Logs finding: store the result from check_vpc_flow_logs().

    FAIL means relevant REJECT evidence exists. PASS means ACCEPT only, with no
    REJECT. UNKNOWN means no matching rows, NODATA, SKIPDATA, or missing IPs.
    ACCEPT still does not prove the database session succeeded.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    status = str(check.get("status") or "UNKNOWN")
    port = check.get("port") or 5432
    summary = str(check.get("summary") or "UNKNOWN")
    evidence = list(check.get("evidence") or [])
    missing = list(check.get("missing_information") or [])
    caveats = list(check.get("caveats") or [])
    affected_resources = [
        {
            "resource_type": "ec2_instance",
            "resource_id": ec2_id,
            "private_ip": check.get("ec2_ip"),
        },
        {
            "resource_type": "rds_instance",
            "resource_id": rds_id,
            "private_ip": check.get("rds_ip"),
        },
    ]

    if status == "PASS":
        return build_finding(
            scenario_id="EC2_TO_RDS_FLOW_LOG_CHECK",
            title="EC2 to RDS VPC Flow Logs",
            status="PASS",
            severity="INFO",
            confidence=0.7,
            affected_resources=affected_resources,
            evidence=[
                f"VPC Flow Logs show ACCEPT for TCP {port} between EC2 and RDS, with no REJECT row for that path."
            ]
            + caveats,
            root_cause=(
                f"Flow Logs recorded ACCEPT traffic from EC2 {ec2_id} to RDS {rds_id} on TCP {port}."
            ),
            recommended_fix=(
                "No Flow Log rejection was found for this path. Continue with Security Group and Network ACL findings "
                "if the application still cannot connect."
            ),
        )

    if status == "FAIL":
        fail_evidence = [
            line
            for line in evidence
            if str(line).startswith("[FAIL]") or str(line).startswith("[MIXED]") or str(line).startswith("[REJECT]")
        ]
        return build_finding(
            scenario_id="EC2_TO_RDS_FLOW_LOG_CHECK",
            title="EC2 to RDS VPC Flow Logs",
            status="FAIL",
            severity="HIGH",
            confidence=0.85,
            affected_resources=affected_resources,
            evidence=(fail_evidence or evidence) + caveats,
            root_cause=(
                f"VPC Flow Logs show REJECT evidence for TCP {port} from EC2 {ec2_id} to RDS {rds_id}"
                + (" (ACCEPT rows also exist on another interface)." if summary == "MIXED" else ".")
            ),
            recommended_fix=(
                "Investigate the REJECT at the destination interface. Compare Security Group inbound rules "
                "and Network ACL inbound rules on the RDS subnet; Flow Logs do not name which control blocked the packet."
            ),
            missing_information=missing,
        )

    return build_finding(
        scenario_id="EC2_TO_RDS_FLOW_LOG_CHECK",
        title="EC2 to RDS VPC Flow Logs",
        status="UNKNOWN",
        severity="LOW",
        confidence=0.4,
        affected_resources=affected_resources,
        evidence=evidence + caveats,
        root_cause=(
            "VPC Flow Logs do not provide enough EC2-to-RDS traffic evidence "
            f"(summary={summary})."
        ),
        recommended_fix=(
            "Include top-level flow_logs in the snapshot (use the collector sample snapshot, which merges "
            "sample_aws_inventory.json with sample_vpc_flow_logs.json), ensure both private IPs are present, "
            "or confirm Flow Logs are enabled for the ENIs on this path."
        ),
        missing_information=missing,
    )


# =============================================================================
# DNS VALIDATION — Steps 3–6
#
# Offline DNS diagnosis has three parts:
#   1. VPC DNS settings (enable_dns_support / enable_dns_hostnames)
#   2. RDS endpoint hostname data on the resource
#   3. Separate dns_lookups evidence (not a live query)
#
# Enabled VPC DNS does not prove the hostname resolves. A successful lookup
# row does not prove the database accepted the connection.
# check_ec2_rds_dns() combines the three; build_dns_finding() stores the result,
# and analyze_snapshot() appends that finding for each EC2-RDS pair.
# =============================================================================
def _hostname_usable_for_dns(value: Any) -> tuple[bool, str | None]:
    """Return (ok, hostname). Reject blank, whitespace-only, or IP-only values."""
    if value is None:
        return False, None
    text = str(value).strip()
    if not text:
        return False, None
    if " " in text or "\t" in text:
        return False, None
    # A bare IP is not an RDS DNS name for this check.
    try:
        ipaddress.ip_address(text)
        return False, text
    except ValueError:
        pass
    if "." not in text:
        return False, text
    return True, text


def check_vpc_dns_settings(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    indexed: dict[str, Any],
) -> dict[str, Any]:
    """Check VPC DNS support and DNS hostnames for the EC2/RDS VPC.

    PASS when both flags are True. FAIL when either flag is False. UNKNOWN when
    the VPC or a flag is missing. Enabled settings do not prove endpoint
    resolution works.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    ec2_vpc = _vpc_id_of(ec2)
    rds_vpc = _vpc_id_of(rds)
    missing: list[str] = []
    evidence: list[str] = []

    if ec2_vpc is None:
        missing.append(f"EC2 {ec2_id} has no vpc_id.")
    if rds_vpc is None:
        missing.append(f"RDS {rds_id} has no vpc_id.")
    if missing:
        return {
            "status": "UNKNOWN",
            "vpc_id": None,
            "enable_dns_support": None,
            "enable_dns_hostnames": None,
            "evidence": [
                "[UNKNOWN] Cannot check VPC DNS settings because a vpc_id is missing."
            ],
            "missing_information": missing,
            "caveats": [
                "Enabled VPC DNS settings do not prove the RDS endpoint hostname resolves."
            ],
        }

    if ec2_vpc != rds_vpc:
        return {
            "status": "UNKNOWN",
            "vpc_id": None,
            "enable_dns_support": None,
            "enable_dns_hostnames": None,
            "evidence": [
                f"[UNKNOWN] EC2 {ec2_id} is in VPC {ec2_vpc} but RDS {rds_id} is in VPC {rds_vpc}; "
                "VPC DNS settings cannot be compared for one shared VPC."
            ],
            "missing_information": [
                f"EC2 and RDS are in different VPCs ({ec2_vpc} vs {rds_vpc})."
            ],
            "caveats": [
                "Enabled VPC DNS settings do not prove the RDS endpoint hostname resolves."
            ],
        }

    vpcs_by_id = indexed.get("vpcs_by_id") if isinstance(indexed, dict) else None
    vpc = vpcs_by_id.get(ec2_vpc) if isinstance(vpcs_by_id, dict) else None
    if not isinstance(vpc, dict):
        return {
            "status": "UNKNOWN",
            "vpc_id": ec2_vpc,
            "enable_dns_support": None,
            "enable_dns_hostnames": None,
            "evidence": [
                f"[UNKNOWN] VPC {ec2_vpc} was not found in the snapshot, so DNS settings cannot be checked."
            ],
            "missing_information": [f"VPC {ec2_vpc} is missing from the snapshot."],
            "caveats": [
                "Enabled VPC DNS settings do not prove the RDS endpoint hostname resolves."
            ],
        }

    support_present = "enable_dns_support" in vpc
    hostnames_present = "enable_dns_hostnames" in vpc
    support = vpc.get("enable_dns_support") if support_present else None
    hostnames = vpc.get("enable_dns_hostnames") if hostnames_present else None

    if not support_present:
        missing.append(f"VPC {ec2_vpc} has no enable_dns_support field.")
    if not hostnames_present:
        missing.append(f"VPC {ec2_vpc} has no enable_dns_hostnames field.")
    if support is None and support_present:
        missing.append(f"VPC {ec2_vpc} enable_dns_support is null.")
    if hostnames is None and hostnames_present:
        missing.append(f"VPC {ec2_vpc} enable_dns_hostnames is null.")

    if missing:
        return {
            "status": "UNKNOWN",
            "vpc_id": ec2_vpc,
            "enable_dns_support": support,
            "enable_dns_hostnames": hostnames,
            "evidence": [
                f"[UNKNOWN] VPC {ec2_vpc} DNS attributes are incomplete, so DNS settings cannot be judged."
            ],
            "missing_information": missing,
            "caveats": [
                "Enabled VPC DNS settings do not prove the RDS endpoint hostname resolves."
            ],
        }

    # Explicit False must FAIL.
    if support is False or hostnames is False:
        if support is False:
            evidence.append(
                f"[FAIL] VPC {ec2_vpc} has enable_dns_support=false; private DNS resolution inside the VPC is disabled."
            )
        else:
            evidence.append(f"[PASS] VPC {ec2_vpc} has enable_dns_support=true.")
        if hostnames is False:
            evidence.append(
                f"[FAIL] VPC {ec2_vpc} has enable_dns_hostnames=false; private RDS DNS hostnames are not assigned/resolvable as expected."
            )
        else:
            evidence.append(f"[PASS] VPC {ec2_vpc} has enable_dns_hostnames=true.")
        return {
            "status": "FAIL",
            "vpc_id": ec2_vpc,
            "enable_dns_support": support,
            "enable_dns_hostnames": hostnames,
            "evidence": evidence,
            "missing_information": [],
            "caveats": [
                "Enabled VPC DNS settings do not prove the RDS endpoint hostname resolves."
            ],
        }

    if support is True and hostnames is True:
        return {
            "status": "PASS",
            "vpc_id": ec2_vpc,
            "enable_dns_support": True,
            "enable_dns_hostnames": True,
            "evidence": [
                f"[PASS] VPC {ec2_vpc} has enable_dns_support=true and enable_dns_hostnames=true."
            ],
            "missing_information": [],
            "caveats": [
                "Enabled VPC DNS settings do not prove the RDS endpoint hostname resolves."
            ],
        }

    # Non-boolean unexpected values.
    return {
        "status": "UNKNOWN",
        "vpc_id": ec2_vpc,
        "enable_dns_support": support,
        "enable_dns_hostnames": hostnames,
        "evidence": [
            f"[UNKNOWN] VPC {ec2_vpc} DNS flags are present but not clear boolean values."
        ],
        "missing_information": [
            f"VPC {ec2_vpc} DNS flags need boolean enable_dns_support and enable_dns_hostnames."
        ],
        "caveats": [
            "Enabled VPC DNS settings do not prove the RDS endpoint hostname resolves."
        ],
    }


def check_rds_endpoint_data(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    indexed: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate that the RDS endpoint hostname is present and usable for DNS.

    Does not perform a DNS lookup. Does not treat private_ip as permanently fixed.
    """
    del indexed  # Reserved for signature consistency with other checks.
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    missing: list[str] = []
    evidence: list[str] = []

    if not isinstance(rds, dict):
        return {
            "status": "UNKNOWN",
            "endpoint": None,
            "db_instance_id": None,
            "evidence": ["[UNKNOWN] RDS resource is missing, so the endpoint cannot be checked."],
            "missing_information": ["RDS resource is not a dictionary."],
            "caveats": [],
        }

    db_instance_id = rds.get("db_instance_id")
    if not db_instance_id or not str(db_instance_id).strip():
        missing.append("RDS resource has no db_instance_id.")

    if "endpoint" not in rds:
        missing.append(f"RDS {rds_id} has no endpoint field.")
        return {
            "status": "UNKNOWN",
            "endpoint": None,
            "db_instance_id": str(db_instance_id).strip() if db_instance_id else None,
            "evidence": [
                f"[UNKNOWN] RDS {rds_id} has no endpoint field, so DNS diagnosis cannot start."
            ],
            "missing_information": missing,
            "caveats": [
                "Endpoint presence does not prove DNS resolution or that the private IP never changes."
            ],
        }

    raw_endpoint = rds.get("endpoint")
    if raw_endpoint is None or not str(raw_endpoint).strip():
        missing.append(f"RDS {rds_id} endpoint is missing or blank.")
        return {
            "status": "FAIL",
            "endpoint": None,
            "db_instance_id": str(db_instance_id).strip() if db_instance_id else None,
            "evidence": [
                f"[FAIL] RDS {rds_id} endpoint is missing or blank, so there is no hostname to resolve."
            ],
            "missing_information": missing,
            "caveats": [
                "Endpoint presence does not prove DNS resolution or that the private IP never changes."
            ],
        }

    usable, hostname = _hostname_usable_for_dns(raw_endpoint)
    if not usable:
        missing.append(f"RDS {rds_id} endpoint '{raw_endpoint}' is not a usable DNS hostname.")
        return {
            "status": "FAIL",
            "endpoint": hostname,
            "db_instance_id": str(db_instance_id).strip() if db_instance_id else None,
            "evidence": [
                f"[FAIL] RDS {rds_id} endpoint '{raw_endpoint}' is not a usable DNS hostname."
            ],
            "missing_information": missing,
            "caveats": [
                "Endpoint presence does not prove DNS resolution or that the private IP never changes."
            ],
        }

    if missing:
        # Hostname is usable, but identity is incomplete → UNKNOWN rather than PASS.
        evidence.append(f"[PASS] RDS endpoint hostname is present: {hostname}.")
        evidence.append(
            f"[UNKNOWN] RDS identity is incomplete, so endpoint data is only partially validated."
        )
        return {
            "status": "UNKNOWN",
            "endpoint": hostname,
            "db_instance_id": None,
            "evidence": evidence,
            "missing_information": missing,
            "caveats": [
                "Endpoint presence does not prove DNS resolution or that the private IP never changes."
            ],
        }

    return {
        "status": "PASS",
        "endpoint": hostname,
        "db_instance_id": str(db_instance_id).strip(),
        "evidence": [
            f"[PASS] RDS {rds_id} has usable endpoint hostname {hostname}."
        ],
        "missing_information": [],
        "caveats": [
            "Endpoint presence does not prove DNS resolution or that the private IP never changes."
        ],
    }


def check_rds_endpoint_resolution(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    indexed: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate offline dns_lookups evidence for the RDS endpoint.

    PASS when a matching SUCCESS lookup has at least one resolved IP.
    FAIL when matching evidence explicitly shows resolution failure.
    An unexpected IP (vs inventory private_ip / expected_ip) is UNKNOWN for
    investigation, not an automatic FAIL. Missing evidence is UNKNOWN.
    Does not perform live DNS queries.
    """
    del ec2  # Pair context reserved; matching is by RDS endpoint hostname.
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    usable, hostname = _hostname_usable_for_dns(
        rds.get("endpoint") if isinstance(rds, dict) else None
    )
    lookups = indexed.get("dns_lookups") if isinstance(indexed, dict) else None
    if not isinstance(lookups, list):
        lookups = []

    caveats = [
        "Offline DNS lookup evidence is not a live query.",
        "A successful lookup does not prove the database accepted the connection.",
        "RDS endpoint IP addresses can change; a mismatch with inventory private_ip needs investigation, not an automatic FAIL.",
    ]

    if not usable or not hostname:
        return {
            "status": "UNKNOWN",
            "endpoint": hostname,
            "matched_lookups": [],
            "resolved_ips": [],
            "reference_ip": None,
            "evidence": [
                f"[UNKNOWN] Cannot evaluate DNS resolution for RDS {rds_id} because the endpoint hostname is missing or unusable."
            ],
            "missing_information": [f"RDS {rds_id} has no usable endpoint hostname."],
            "caveats": caveats,
        }

    matched = [
        row
        for row in lookups
        if isinstance(row, dict)
        and str(row.get("query_name") or "").strip().lower() == hostname.lower()
    ]
    reference_ip = None
    if isinstance(rds, dict):
        expected = None
        for row in matched:
            if row.get("expected_ip"):
                expected = str(row.get("expected_ip")).strip()
                break
        private = rds.get("private_ip")
        private_text = str(private).strip() if private else ""
        reference_ip = expected or (private_text or None)

    if not matched:
        missing = [
            f"No dns_lookups row matches RDS endpoint {hostname}.",
        ]
        if not lookups:
            missing.insert(
                0,
                "Snapshot has no dns_lookups records. Include sample_dns_lookups.json via the collector snapshot.",
            )
        return {
            "status": "UNKNOWN",
            "endpoint": hostname,
            "matched_lookups": [],
            "resolved_ips": [],
            "reference_ip": reference_ip,
            "evidence": [
                f"[UNKNOWN] No offline DNS resolution evidence was found for {hostname}."
            ],
            "missing_information": missing,
            "caveats": caveats,
        }

    # Prefer explicit FAIL evidence when present.
    fail_rows = [
        row
        for row in matched
        if str(row.get("status") or "").upper() in {"FAIL", "FAILED", "ERROR", "NXDOMAIN"}
    ]
    success_rows = [
        row for row in matched if str(row.get("status") or "").upper() == "SUCCESS"
    ]

    if fail_rows and not success_rows:
        errors = [
            str(row.get("error") or row.get("status") or "resolution failed")
            for row in fail_rows
        ]
        return {
            "status": "FAIL",
            "endpoint": hostname,
            "matched_lookups": fail_rows,
            "resolved_ips": [],
            "reference_ip": reference_ip,
            "evidence": [
                f"[FAIL] Offline DNS evidence shows resolution failure for {hostname} ({', '.join(errors)})."
            ],
            "missing_information": [],
            "caveats": caveats,
        }

    if success_rows:
        resolved: list[str] = []
        invalid_values: list[str] = []
        for row in success_rows:
            for ip in row.get("resolved_ips") or []:
                text = str(ip).strip()
                if not text:
                    continue
                try:
                    ipaddress.ip_address(text)
                except ValueError:
                    if text not in invalid_values:
                        invalid_values.append(text)
                    continue
                if text not in resolved:
                    resolved.append(text)
        if invalid_values and not resolved:
            return {
                "status": "FAIL",
                "endpoint": hostname,
                "matched_lookups": success_rows,
                "resolved_ips": [],
                "reference_ip": reference_ip,
                "evidence": [
                    f"[FAIL] DNS response for {hostname} is invalid: resolved_ips are not usable addresses "
                    f"({', '.join(invalid_values)})."
                ],
                "missing_information": [],
                "caveats": caveats,
            }
        if not resolved:
            return {
                "status": "FAIL",
                "endpoint": hostname,
                "matched_lookups": success_rows,
                "resolved_ips": [],
                "reference_ip": reference_ip,
                "evidence": [
                    f"[FAIL] DNS response for {hostname} is invalid: status SUCCESS but resolved_ips is empty."
                ],
                "missing_information": [],
                "caveats": caveats,
            }

        evidence = [
            f"[PASS] Offline DNS evidence shows {hostname} resolved to {', '.join(resolved)}."
        ]
        if reference_ip and reference_ip not in resolved:
            evidence.append(
                f"[UNKNOWN] Resolved IP(s) {', '.join(resolved)} differ from reference IP {reference_ip}; "
                "investigate (RDS endpoint addresses can change)."
            )
            return {
                "status": "UNKNOWN",
                "endpoint": hostname,
                "matched_lookups": success_rows,
                "resolved_ips": resolved,
                "reference_ip": reference_ip,
                "evidence": evidence,
                "missing_information": [],
                "caveats": caveats,
            }

        if reference_ip and reference_ip in resolved:
            evidence.append(
                f"[PASS] Resolved address includes reference IP {reference_ip}."
            )
        return {
            "status": "PASS",
            "endpoint": hostname,
            "matched_lookups": success_rows,
            "resolved_ips": resolved,
            "reference_ip": reference_ip,
            "evidence": evidence,
            "missing_information": [],
            "caveats": caveats,
        }

    return {
        "status": "UNKNOWN",
        "endpoint": hostname,
        "matched_lookups": matched,
        "resolved_ips": [],
        "reference_ip": reference_ip,
        "evidence": [
            f"[UNKNOWN] DNS evidence for {hostname} is present but not a clear SUCCESS or FAIL result."
        ],
        "missing_information": [
            f"dns_lookups for {hostname} has unrecognized or incomplete status values."
        ],
        "caveats": caveats,
    }


def _combine_dns_statuses(statuses: list[str]) -> str:
    """FAIL wins; PASS only when every status is PASS; otherwise UNKNOWN."""
    if "FAIL" in statuses:
        return "FAIL"
    if statuses and all(status == "PASS" for status in statuses):
        return "PASS"
    return "UNKNOWN"


def check_ec2_rds_dns(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    indexed: dict[str, Any],
) -> dict[str, Any]:
    """Coordinate VPC DNS settings, endpoint data, and offline resolution checks.

    FAIL when any mandatory check fails. UNKNOWN when nothing fails but evidence
    is incomplete. PASS only when all three checks PASS.
    """
    vpc_check = check_vpc_dns_settings(ec2, rds, indexed)
    endpoint_check = check_rds_endpoint_data(ec2, rds, indexed)
    resolution_check = check_rds_endpoint_resolution(ec2, rds, indexed)

    status = _combine_dns_statuses(
        [
            str(vpc_check.get("status") or "UNKNOWN"),
            str(endpoint_check.get("status") or "UNKNOWN"),
            str(resolution_check.get("status") or "UNKNOWN"),
        ]
    )

    evidence: list[str] = []
    missing: list[str] = []
    caveats: list[str] = []
    for part in (vpc_check, endpoint_check, resolution_check):
        evidence.extend(part.get("evidence") or [])
        for item in part.get("missing_information") or []:
            if item not in missing:
                missing.append(item)
        for item in part.get("caveats") or []:
            if item not in caveats:
                caveats.append(item)

    return {
        "status": status,
        "vpc_dns": vpc_check,
        "endpoint_data": endpoint_check,
        "resolution": resolution_check,
        "endpoint": endpoint_check.get("endpoint") or resolution_check.get("endpoint"),
        "vpc_id": vpc_check.get("vpc_id"),
        "resolved_ips": list(resolution_check.get("resolved_ips") or []),
        "evidence": evidence,
        "caveats": caveats,
        "missing_information": missing,
    }


def build_dns_finding(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    check: dict[str, Any],
) -> dict[str, Any]:
    """DNS finding: store the combined result from check_ec2_rds_dns().

    PASS means VPC DNS flags, endpoint data, and offline resolution evidence all
    succeeded. FAIL means a reliable mandatory DNS check failed. UNKNOWN means
    required evidence is missing, incomplete, or needs investigation (including
    an unexpected resolved IP). Enabled VPC DNS or a successful lookup does not
    prove the database accepted the connection.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    status = str(check.get("status") or "UNKNOWN")
    endpoint = check.get("endpoint")
    vpc_id = check.get("vpc_id")
    resolved_ips = list(check.get("resolved_ips") or [])
    evidence = list(check.get("evidence") or [])
    missing = list(check.get("missing_information") or [])
    caveats = list(check.get("caveats") or [])
    affected_resources = [
        {
            "resource_type": "ec2_instance",
            "resource_id": ec2_id,
            "vpc_id": vpc_id,
        },
        {
            "resource_type": "rds_instance",
            "resource_id": rds_id,
            "endpoint": endpoint,
            "vpc_id": vpc_id,
        },
    ]

    if status == "PASS":
        resolved_text = ", ".join(resolved_ips) if resolved_ips else "an address"
        return build_finding(
            scenario_id="EC2_TO_RDS_DNS_CHECK",
            title="EC2 to RDS DNS configuration and resolution",
            status="PASS",
            severity="INFO",
            confidence=0.75,
            affected_resources=affected_resources,
            evidence=[
                f"VPC DNS settings, RDS endpoint data, and offline resolution evidence are consistent "
                f"for {endpoint or rds_id} (resolved to {resolved_text})."
            ]
            + caveats,
            root_cause=(
                f"Offline DNS evidence shows EC2 {ec2_id} can resolve RDS {rds_id} "
                f"endpoint {endpoint} within VPC {vpc_id}."
            ),
            recommended_fix=(
                "No DNS configuration or resolution defect was found in the snapshot. "
                "If the application still cannot connect, continue with Security Group, "
                "Network ACL, and Flow Logs findings."
            ),
        )

    if status == "FAIL":
        fail_evidence = [
            line
            for line in evidence
            if str(line).startswith("[FAIL]")
        ]
        return build_finding(
            scenario_id="EC2_TO_RDS_DNS_CHECK",
            title="EC2 to RDS DNS configuration and resolution",
            status="FAIL",
            severity="HIGH",
            confidence=0.85,
            affected_resources=affected_resources,
            evidence=(fail_evidence or evidence) + caveats,
            root_cause=(
                f"A mandatory DNS check failed for EC2 {ec2_id} to RDS {rds_id}"
                + (f" endpoint {endpoint}." if endpoint else ".")
            ),
            recommended_fix=(
                "Fix the failing DNS control: enable VPC DNS support/hostnames if disabled, "
                "correct the RDS endpoint hostname if invalid, or investigate offline DNS "
                "resolution failure evidence for the endpoint."
            ),
            missing_information=missing,
        )

    return build_finding(
        scenario_id="EC2_TO_RDS_DNS_CHECK",
        title="EC2 to RDS DNS configuration and resolution",
        status="UNKNOWN",
        severity="LOW",
        confidence=0.4,
        affected_resources=affected_resources,
        evidence=evidence + caveats,
        root_cause=(
            "DNS configuration or resolution could not be confirmed from the snapshot "
            "(missing attributes, missing dns_lookups, or evidence that needs investigation)."
        ),
        recommended_fix=(
            "Include VPC enable_dns_support/enable_dns_hostnames, a usable RDS endpoint, "
            "and top-level dns_lookups in the snapshot (use the collector sample snapshot, "
            "which merges sample_dns_lookups.json). Treat an unexpected resolved IP as "
            "investigative — RDS endpoint addresses can change."
        ),
        missing_information=missing,
    )


# =============================================================================
# EC2 HIGH CPU
#
# Uses offline CloudWatch alert evidence from snapshot["alerts"]
# (metric_name=CPUUtilization). Does not call CloudWatch or fetch live metrics.
# check_ec2_cpu_utilization() evaluates the value; build_cpu_finding() stores it,
# and analyze_snapshot() appends that finding for each EC2 in a matched pair.
# =============================================================================
def _cpu_alerts_for_ec2(
    ec2: dict[str, Any],
    indexed: dict[str, Any],
) -> list[dict[str, Any]]:
    """Return CPUUtilization alerts that match the EC2 instance id."""
    instance_id = None
    if isinstance(ec2, dict):
        instance_id = str(ec2.get("instance_id") or "").strip() or None
    if not instance_id:
        return []

    alerts = indexed.get("alerts") if isinstance(indexed, dict) else None
    if not isinstance(alerts, list):
        return []

    matched: list[dict[str, Any]] = []
    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        metric = str(alert.get("metric_name") or "").strip().lower()
        if metric != "cpuutilization":
            continue
        resource_id = str(alert.get("resource_id") or "").strip()
        if resource_id != instance_id:
            continue
        service = str(alert.get("service") or "").strip().upper()
        if service and service not in {"EC2", "AWS", "UNKNOWN"}:
            continue
        matched.append(alert)
    return matched


def _select_cpu_alert(alerts: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Prefer ALARM/OPEN rows, then the newest detected_at when present."""
    if not alerts:
        return None

    def _rank(alert: dict[str, Any]) -> tuple[int, str]:
        state = str(alert.get("state") or "").upper()
        status = str(alert.get("status") or "").upper()
        priority = 0
        if state == "ALARM" or status == "OPEN":
            priority = 2
        elif state in {"OK", "INSUFFICIENT_DATA"}:
            priority = 1
        detected = str(alert.get("detected_at") or "")
        return (priority, detected)

    return sorted(alerts, key=_rank, reverse=True)[0]


def check_ec2_cpu_utilization(
    ec2: dict[str, Any],
    indexed: dict[str, Any],
    *,
    default_threshold: float = DEFAULT_EC2_CPU_THRESHOLD,
) -> dict[str, Any]:
    """Check EC2 CPU utilization using offline CloudWatch alert evidence.

    PASS when a matching CPUUtilization alert has a numeric current_value below
    the threshold and is not in ALARM. FAIL when current_value meets or exceeds
    the threshold (or an ALARM row reports a high value). UNKNOWN when the
    instance id, alert, threshold, or current_value is missing/unusable.

    Does not identify which process caused high CPU. Does not call AWS.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name") if isinstance(ec2, dict) else "unknown"
    instance_id = (
        str(ec2.get("instance_id") or "").strip() if isinstance(ec2, dict) else ""
    )
    caveats = [
        "High CPUUtilization evidence does not identify which process or thread caused the load.",
        "Offline alert evidence is not a live CloudWatch GetMetricData query.",
    ]

    if not instance_id:
        return {
            "status": "UNKNOWN",
            "instance_id": None,
            "metric_name": "CPUUtilization",
            "threshold": default_threshold,
            "current_value": None,
            "alarm_name": None,
            "alarm_state": None,
            "matched_alerts": [],
            "evidence": [
                "[UNKNOWN] Cannot check CPU utilization because the EC2 instance_id is missing."
            ],
            "missing_information": ["EC2 resource has no instance_id."],
            "caveats": caveats,
        }

    matched = _cpu_alerts_for_ec2(ec2, indexed)
    alert = _select_cpu_alert(matched)
    if alert is None:
        missing = [
            f"No CPUUtilization CloudWatch alert matches EC2 {instance_id}.",
        ]
        alerts = indexed.get("alerts") if isinstance(indexed, dict) else None
        if not isinstance(alerts, list) or not alerts:
            missing.insert(
                0,
                "Snapshot has no alerts. Include sample_cloudwatch_alerts.json via the collector snapshot.",
            )
        return {
            "status": "UNKNOWN",
            "instance_id": instance_id,
            "metric_name": "CPUUtilization",
            "threshold": default_threshold,
            "current_value": None,
            "alarm_name": None,
            "alarm_state": None,
            "matched_alerts": [],
            "evidence": [
                f"[UNKNOWN] No offline CPUUtilization alert evidence was found for EC2 {ec2_id}."
            ],
            "missing_information": missing,
            "caveats": caveats,
        }

    alarm_name = alert.get("alarm_name")
    alarm_state = str(alert.get("state") or "").upper() or None
    current_value = _safe_float(alert.get("current_value"))
    alert_threshold = _safe_float(alert.get("threshold"))
    threshold = alert_threshold if alert_threshold is not None else float(default_threshold)

    if current_value is None:
        return {
            "status": "UNKNOWN",
            "instance_id": instance_id,
            "metric_name": "CPUUtilization",
            "threshold": threshold,
            "current_value": None,
            "alarm_name": alarm_name,
            "alarm_state": alarm_state,
            "matched_alerts": matched,
            "evidence": [
                f"[UNKNOWN] CPUUtilization alert {alarm_name or '(unnamed)'} for EC2 {ec2_id} "
                f"has state={alarm_state or 'unknown'} but no usable current_value."
            ],
            "missing_information": [
                f"Alert {alarm_name or alarm_state or 'CPUUtilization'} is missing current_value."
            ],
            "caveats": caveats,
        }

    # Value at or above threshold → FAIL (ALARM state reinforces, but value is enough).
    if current_value >= threshold:
        evidence = [
            f"[FAIL] EC2 {ec2_id} CPUUtilization is {current_value}% "
            f"(threshold {threshold}%)."
        ]
        if alarm_state == "ALARM":
            evidence.append(
                f"[FAIL] CloudWatch alarm {alarm_name or 'CPUUtilization'} is in ALARM state."
            )
        return {
            "status": "FAIL",
            "instance_id": instance_id,
            "metric_name": "CPUUtilization",
            "threshold": threshold,
            "current_value": current_value,
            "alarm_name": alarm_name,
            "alarm_state": alarm_state,
            "matched_alerts": matched,
            "evidence": evidence,
            "missing_information": [],
            "caveats": caveats,
        }

    # Below threshold but still ALARM → inconsistent / needs investigation.
    if alarm_state == "ALARM":
        return {
            "status": "UNKNOWN",
            "instance_id": instance_id,
            "metric_name": "CPUUtilization",
            "threshold": threshold,
            "current_value": current_value,
            "alarm_name": alarm_name,
            "alarm_state": alarm_state,
            "matched_alerts": matched,
            "evidence": [
                f"[UNKNOWN] EC2 {ec2_id} CPUUtilization is {current_value}% below threshold "
                f"{threshold}%, but alarm {alarm_name or 'CPUUtilization'} is still ALARM."
            ],
            "missing_information": [
                "CPU alert state and current_value disagree; refresh alert/metric evidence."
            ],
            "caveats": caveats,
        }

    return {
        "status": "PASS",
        "instance_id": instance_id,
        "metric_name": "CPUUtilization",
        "threshold": threshold,
        "current_value": current_value,
        "alarm_name": alarm_name,
        "alarm_state": alarm_state,
        "matched_alerts": matched,
        "evidence": [
            f"[PASS] EC2 {ec2_id} CPUUtilization is {current_value}% "
            f"(below threshold {threshold}%)."
        ],
        "missing_information": [],
        "caveats": caveats,
    }


def build_cpu_finding(
    ec2: dict[str, Any],
    check: dict[str, Any],
) -> dict[str, Any]:
    """EC2 high-CPU finding: store the result from check_ec2_cpu_utilization().

    FAIL means CPUUtilization meets or exceeds the threshold. PASS means the
    reported value is below threshold and not in ALARM. UNKNOWN means alert
    evidence is missing or incomplete. This finding is separate from EC2-to-RDS
    connectivity checks.
    """
    ec2_id = _resource_label(ec2, "instance_id", "name")
    status = str(check.get("status") or "UNKNOWN")
    threshold = check.get("threshold")
    current_value = check.get("current_value")
    alarm_name = check.get("alarm_name")
    alarm_state = check.get("alarm_state")
    evidence = list(check.get("evidence") or [])
    missing = list(check.get("missing_information") or [])
    caveats = list(check.get("caveats") or [])
    affected_resources = [
        {
            "resource_type": "ec2_instance",
            "resource_id": ec2_id,
            "instance_id": check.get("instance_id"),
            "metric_name": check.get("metric_name") or "CPUUtilization",
            "current_value": current_value,
            "threshold": threshold,
            "alarm_name": alarm_name,
            "alarm_state": alarm_state,
        }
    ]

    if status == "PASS":
        return build_finding(
            scenario_id="EC2_HIGH_CPU_CHECK",
            title="EC2 high CPU utilization",
            status="PASS",
            severity="INFO",
            confidence=0.75,
            affected_resources=affected_resources,
            evidence=[
                f"EC2 {ec2_id} CPUUtilization is {current_value}% "
                f"(below threshold {threshold}%)."
            ]
            + caveats,
            root_cause=(
                f"No high-CPU condition was found for EC2 {ec2_id} in the offline alert evidence."
            ),
            recommended_fix=(
                "No CPU remediation is required based on the available CloudWatch alert evidence."
            ),
        )

    if status == "FAIL":
        fail_evidence = [
            line for line in evidence if str(line).startswith("[FAIL]")
        ]
        return build_finding(
            scenario_id="EC2_HIGH_CPU_CHECK",
            title="EC2 high CPU utilization",
            status="FAIL",
            severity="HIGH",
            confidence=0.85,
            affected_resources=affected_resources,
            evidence=(fail_evidence or evidence) + caveats,
            root_cause=(
                f"EC2 {ec2_id} CPUUtilization is {current_value}% at or above threshold "
                f"{threshold}%"
                + (f" (alarm {alarm_name} is {alarm_state})." if alarm_name else ".")
            ),
            recommended_fix=(
                "Investigate processes and application load on the EC2 instance, review recent "
                "deployments, and consider scaling or optimizing the Spring Boot workload. "
                "High CPU can increase API latency even when network path checks PASS."
            ),
            missing_information=missing,
        )

    return build_finding(
        scenario_id="EC2_HIGH_CPU_CHECK",
        title="EC2 high CPU utilization",
        status="UNKNOWN",
        severity="LOW",
        confidence=0.4,
        affected_resources=affected_resources,
        evidence=evidence + caveats,
        root_cause=(
            "EC2 CPU utilization could not be confirmed from the snapshot "
            "(missing CPUUtilization alert evidence or incomplete current_value/threshold)."
        ),
        recommended_fix=(
            "Include CloudWatch alerts in the snapshot (sample_cloudwatch_alerts.json via the "
            "collector) with metric_name=CPUUtilization, resource_id matching the instance, "
            "threshold, and current_value."
        ),
        missing_information=missing,
    )


def summarize_findings(findings: list[dict[str, Any]]) -> dict[str, int]:
    """Step 3: Count findings. FAIL is confirmed. UNKNOWN is suspected. PASS is only a total."""
    return {
        "total_findings": len(findings),
        "confirmed": sum(1 for finding in findings if finding.get("status") == "FAIL"),
        "suspected": sum(1 for finding in findings if finding.get("status") == "UNKNOWN"),
    }


# =============================================================================
# COMBINED EC2-to-RDS CONNECTIVITY DIAGNOSIS
#
# Aggregates VPC, private IP, security group, NACL, Flow Logs, and DNS checks
# into one overall finding. Individual findings remain; this adds the rollup.
# =============================================================================
_CONNECTIVITY_CHECK_ORDER = (
    ("vpc", "VPC connectivity"),
    ("private_ip", "Private IP validation"),
    ("security_group", "Security Group"),
    ("nacl", "NACL"),
    ("flow_logs", "VPC Flow Logs"),
    ("dns", "DNS resolution"),
)


def _combine_connectivity_statuses(statuses: list[str]) -> str:
    """FAIL wins; PASS only when every status is PASS; otherwise UNKNOWN."""
    if "FAIL" in statuses:
        return "FAIL"
    if statuses and all(status == "PASS" for status in statuses):
        return "PASS"
    return "UNKNOWN"


def _security_group_rollup(
    egress_check: dict[str, Any],
    ingress_check: dict[str, Any],
) -> dict[str, Any]:
    """Combine EC2 egress + RDS ingress into one security-group status."""
    egress_status = str(egress_check.get("status") or "UNKNOWN")
    ingress_status = str(ingress_check.get("status") or "UNKNOWN")
    if "FAIL" in {egress_status, ingress_status}:
        sg_status = "FAIL"
    elif egress_status == "PASS" and ingress_status == "PASS":
        sg_status = "PASS"
    else:
        sg_status = "UNKNOWN"
    return {
        "status": sg_status,
        "egress": egress_check,
        "ingress": ingress_check,
        "evidence": list(egress_check.get("evidence") or [])
        + list(ingress_check.get("evidence") or []),
        "missing_information": list(egress_check.get("missing_information") or [])
        + list(ingress_check.get("missing_information") or []),
    }


def assemble_ec2_rds_connectivity(
    *,
    vpc_check: dict[str, Any],
    ip_check: dict[str, Any],
    egress_check: dict[str, Any],
    ingress_check: dict[str, Any],
    nacl_check: dict[str, Any],
    flow_check: dict[str, Any],
    dns_check: dict[str, Any],
) -> dict[str, Any]:
    """Assemble a combined connectivity result from already-run check dicts."""
    sg_check = _security_group_rollup(egress_check, ingress_check)
    checks = {
        "vpc": vpc_check,
        "private_ip": ip_check,
        "security_group": sg_check,
        "nacl": nacl_check,
        "flow_logs": flow_check,
        "dns": dns_check,
    }
    check_results = [
        {
            "check_id": check_id,
            "label": label,
            "status": str(checks[check_id].get("status") or "UNKNOWN"),
        }
        for check_id, label in _CONNECTIVITY_CHECK_ORDER
    ]
    status = _combine_connectivity_statuses(
        [row["status"] for row in check_results]
    )

    evidence: list[str] = []
    missing: list[str] = []
    for check_id, label in _CONNECTIVITY_CHECK_ORDER:
        part = checks[check_id]
        part_status = str(part.get("status") or "UNKNOWN")
        evidence.append(f"[{part_status}] {label}")
        for item in part.get("missing_information") or []:
            if item not in missing:
                missing.append(item)

    failed = [row["label"] for row in check_results if row["status"] == "FAIL"]
    unknown = [row["label"] for row in check_results if row["status"] == "UNKNOWN"]

    return {
        "status": status,
        "checks": checks,
        "check_results": check_results,
        "failed_checks": failed,
        "unknown_checks": unknown,
        "evidence": evidence,
        "missing_information": missing,
        "egress": egress_check,
        "ingress": ingress_check,
    }


def check_ec2_rds_connectivity(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    indexed: dict[str, Any],
) -> dict[str, Any]:
    """Run all EC2-to-RDS path checks and return a combined connectivity result.

    Individual check dicts are preserved under ``checks``. Overall status is
    FAIL if any mandatory check fails, PASS only when all PASS, else UNKNOWN.
    """
    egress_check = check_ec2_egress(ec2, rds, indexed)
    ingress_check = check_rds_ingress(ec2, rds, indexed)
    return assemble_ec2_rds_connectivity(
        vpc_check=check_same_vpc(ec2, rds),
        ip_check=check_private_ips(ec2, rds, indexed),
        egress_check=egress_check,
        ingress_check=ingress_check,
        nacl_check=check_nacl_path(ec2, rds, indexed),
        flow_check=check_vpc_flow_logs(ec2, rds, indexed),
        dns_check=check_ec2_rds_dns(ec2, rds, indexed),
    )


def build_combined_connectivity_finding(
    ec2: dict[str, Any],
    rds: dict[str, Any],
    check: dict[str, Any],
) -> dict[str, Any]:
    """Overall EC2-to-RDS connectivity finding from check_ec2_rds_connectivity()."""
    ec2_id = _resource_label(ec2, "instance_id", "name")
    rds_id = _resource_label(rds, "db_instance_id", "endpoint")
    status = str(check.get("status") or "UNKNOWN")
    check_results = list(check.get("check_results") or [])
    failed = list(check.get("failed_checks") or [])
    unknown = list(check.get("unknown_checks") or [])
    missing = list(check.get("missing_information") or [])
    checks = check.get("checks") if isinstance(check.get("checks"), dict) else {}

    table_lines = [
        f"{row.get('label')}: {row.get('status')}" for row in check_results
    ]
    evidence = [
        "Combined EC2-to-RDS diagnostic check results:",
        *table_lines,
    ]

    affected_resources = [
        {"resource_type": "ec2_instance", "resource_id": ec2_id},
        {"resource_type": "rds_instance", "resource_id": rds_id},
    ]

    if status == "PASS":
        return build_finding(
            scenario_id="EC2_TO_RDS_CONNECTIVITY",
            title="EC2-to-RDS connectivity diagnosis",
            status="PASS",
            severity="INFO",
            confidence=0.85,
            affected_resources=affected_resources,
            evidence=evidence
            + ["All connectivity checks passed with sufficient evidence."],
            root_cause=(
                f"No connectivity defect was found between EC2 {ec2_id} and RDS {rds_id} "
                "in the snapshot evidence."
            ),
            recommended_fix=(
                "No network path change is required based on the combined diagnosis. "
                "If the application still fails, inspect application logs and database authentication."
            ),
        )

    if status == "FAIL":
        # Prefer the most concrete failing check for root cause text.
        root_parts: list[str] = []
        flow = checks.get("flow_logs") if isinstance(checks, dict) else None
        sg = checks.get("security_group") if isinstance(checks, dict) else None
        dns = checks.get("dns") if isinstance(checks, dict) else None
        nacl = checks.get("nacl") if isinstance(checks, dict) else None
        if isinstance(flow, dict) and flow.get("status") == "FAIL":
            root_parts.append(
                "Flow Logs indicate rejected traffic between EC2 and RDS."
            )
        if isinstance(sg, dict) and sg.get("status") == "FAIL":
            root_parts.append(
                "Security Group rules block EC2-to-RDS traffic on the database port."
            )
        if isinstance(nacl, dict) and nacl.get("status") == "FAIL":
            root_parts.append(
                "Network ACL rules block the EC2-to-RDS request or reply path."
            )
        if isinstance(dns, dict) and dns.get("status") == "FAIL":
            root_parts.append(
                "DNS configuration or offline resolution evidence failed for the RDS endpoint."
            )
        if not root_parts:
            root_parts.append(
                "One or more connectivity checks failed: " + ", ".join(failed) + "."
            )

        recommendation_parts: list[str] = []
        if "VPC Flow Logs" in failed:
            recommendation_parts.append(
                "Investigate the network filtering configuration responsible for the rejected traffic."
            )
        if "Security Group" in failed:
            recommendation_parts.append(
                "Correct EC2 egress and/or RDS ingress rules for the database port."
            )
        if "NACL" in failed:
            recommendation_parts.append(
                "Correct Network ACL allow/deny rules on the EC2 and RDS subnets."
            )
        if "DNS resolution" in failed:
            recommendation_parts.append(
                "Fix VPC DNS settings, the RDS endpoint hostname, or DNS resolution failure evidence."
            )
        if not recommendation_parts:
            recommendation_parts.append(
                "Review the failed checks in the combined diagnosis and remediate each confirmed block."
            )

        return build_finding(
            scenario_id="EC2_TO_RDS_CONNECTIVITY",
            title="EC2-to-RDS connectivity diagnosis",
            status="FAIL",
            severity="HIGH",
            confidence=0.9,
            affected_resources=affected_resources,
            evidence=evidence + [f"Failed checks: {', '.join(failed)}."],
            root_cause=" ".join(root_parts),
            recommended_fix=" ".join(recommendation_parts),
            missing_information=missing,
        )

    unknown_text = ", ".join(unknown) if unknown else "one or more checks"
    return build_finding(
        scenario_id="EC2_TO_RDS_CONNECTIVITY",
        title="EC2-to-RDS connectivity diagnosis",
        status="UNKNOWN",
        severity="LOW",
        confidence=0.45,
        affected_resources=affected_resources,
        evidence=evidence
        + [f"Insufficient or incomplete evidence for: {unknown_text}."],
        root_cause=(
            "Connectivity could not be fully confirmed because required evidence is missing "
            "or incomplete for one or more checks."
        ),
        recommended_fix=(
            "Include complete inventory attributes plus flow_logs and dns_lookups in the snapshot "
            "(use the collector sample snapshot). Do not treat missing evidence as a PASS."
        ),
        missing_information=missing,
    )


def analyze_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Run deterministic network diagnostics against a normalized snapshot.

    Each matched EC2-RDS pair produces VPC, private IP, security group,
    Network ACL, VPC Flow Logs, DNS, combined connectivity, and EC2 high-CPU findings.
    """
    safe_snapshot = snapshot if isinstance(snapshot, dict) else {}
    indexed = index_snapshot(safe_snapshot)
    # 1. Resource identification — which EC2 and which PostgreSQL RDS.
    pairs, _identify_missing = identify_ec2_and_rds_targets(indexed)

    findings: list[dict[str, Any]] = []
    for ec2, rds in pairs:
        # 2. VPC validation — do those two resources share a vpc_id?
        vpc_check = check_same_vpc(ec2, rds)
        findings.append(build_vpc_check_finding(ec2, rds, vpc_check))
        # 3. Private IP validation — are the private IPs valid and inside the CIDRs?
        ip_check = check_private_ips(ec2, rds, indexed)
        findings.append(build_private_ip_finding(ec2, rds, ip_check))
        # 4. Security groups — EC2 egress and RDS ingress for TCP to the database port.
        egress_check = check_ec2_egress(ec2, rds, indexed)
        ingress_check = check_rds_ingress(ec2, rds, indexed)
        findings.append(build_security_group_finding(ec2, rds, egress_check, ingress_check))
        # 5. Network ACLs — request on TCP 5432 and reply on ephemeral ports.
        nacl_check = check_nacl_path(ec2, rds, indexed)
        findings.append(build_nacl_finding(ec2, rds, nacl_check))
        # 6. VPC Flow Logs — ACCEPT / REJECT evidence for the same path.
        flow_check = check_vpc_flow_logs(ec2, rds, indexed)
        findings.append(build_flow_logs_finding(ec2, rds, flow_check))
        # 7. DNS — VPC DNS flags, RDS endpoint data, and offline dns_lookups evidence.
        dns_check = check_ec2_rds_dns(ec2, rds, indexed)
        findings.append(build_dns_finding(ec2, rds, dns_check))
        # 8. Combined EC2-to-RDS connectivity rollup (reuse checks already run).
        connectivity_check = assemble_ec2_rds_connectivity(
            vpc_check=vpc_check,
            ip_check=ip_check,
            egress_check=egress_check,
            ingress_check=ingress_check,
            nacl_check=nacl_check,
            flow_check=flow_check,
            dns_check=dns_check,
        )
        findings.append(
            build_combined_connectivity_finding(ec2, rds, connectivity_check)
        )
        # 9. EC2 high CPU — offline CloudWatch CPUUtilization alert evidence.
        cpu_check = check_ec2_cpu_utilization(ec2, indexed)
        findings.append(build_cpu_finding(ec2, cpu_check))

    return {
        "account_id": safe_snapshot.get("account_id", ""),
        "region": safe_snapshot.get("region", ""),
        "source_mode": safe_snapshot.get("source_mode", "unknown"),
        "findings": findings,
        "summary": summarize_findings(findings),
    }


if __name__ == "__main__":
    print(json.dumps(analyze_snapshot({}), indent=2))
