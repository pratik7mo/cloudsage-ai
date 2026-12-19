# EC2-to-RDS analysis flow

File: `diagnostics/python/src/analyzer.py`

The diagnostics engine answers one question for a normalized inventory snapshot: can the application EC2 instance reach the PostgreSQL RDS instance? It also reports EC2 high-CPU evidence from CloudWatch alerts. It does not call AWS, and the checks do not open JSON files. A collector produces the snapshot first. `analyze_snapshot()` then indexes that dictionary and runs the checks that are wired in today.

Sample inputs:

| File | Role |
| --- | --- |
| `sample-data/sample_aws_inventory.json` | VPC, subnets, routes, SGs, NACLs, EC2, RDS (including VPC DNS flags) |
| `sample-data/sample_vpc_flow_logs.json` | Top-level `flow_logs` |
| `sample-data/sample_dns_lookups.json` | Top-level `dns_lookups` (offline RDS endpoint resolution) |
| `sample-data/sample_cloudwatch_alerts.json` | Top-level `alerts` (includes High CPU) |

Use the collector sample snapshot so inventory, Flow Logs, DNS lookups, and alerts are merged. Inventory alone makes Flow Logs, DNS resolution, and High CPU findings `UNKNOWN` when their evidence sections are missing.

```bash
cd collectors/aws-python
python -m src.main
```

## Sample pair

| Side | Id | Address and network |
| --- | --- | --- |
| EC2 | `i-0a1b2c3d4e5f00501` (`cloudsage-app-server-1`) | `10.0.11.24` in subnet `10.0.11.0/24`, security group `sg-0a1b2c3d4e5f00401` (`cloudsage-app-sg`) |
| RDS | `cloudsage-prod-db` | `10.0.21.45`, port `5432`, subnet `10.0.21.0/24`, security group `sg-0a1b2c3d4e5f00402` (`cloudsage-db-sg`), endpoint `cloudsage-prod-db.c1example23.ap-south-1.rds.amazonaws.com` |
| VPC | `vpc-0a1b2c3d4e5f00001` | `10.0.0.0/16`, region `ap-south-1`, `enable_dns_support=true`, `enable_dns_hostnames=true` |

The EC2 `target_db_endpoint` equals the RDS `endpoint`, so the pair is matched by endpoint, not by guessing.

The same connection is checked from two security-group sides:

- EC2 outbound (`egress_rules`): may `10.0.11.24` send TCP `5432` toward the database?
- RDS inbound (`ingress_rules`): may the database accept TCP `5432` from `10.0.11.24`?

Security groups are stateful. These checks do not add a separate return-traffic rule.

## How a snapshot becomes findings

```text
normalized snapshot
        |
        v
index_snapshot()
        |
        v
identify_ec2_and_rds_targets()  -->  list of (ec2, rds) pairs
        |
        v
for each pair:
    check_same_vpc()                 -->  build_vpc_check_finding()
    check_private_ips()              -->  build_private_ip_finding()
    check_ec2_egress()
    check_rds_ingress()              -->  build_security_group_finding()
    check_nacl_path()                -->  build_nacl_finding()
    check_vpc_flow_logs()            -->  build_flow_logs_finding()
    check_ec2_rds_dns()              -->  build_dns_finding()
    assemble_ec2_rds_connectivity()  -->  build_combined_connectivity_finding()
    check_ec2_cpu_utilization()      -->  build_cpu_finding()
        |
        v
summarize_findings()
```

`analyze_snapshot()` returns `account_id`, `region`, `source_mode`, `findings`, and `summary`.

### Full collector sample results

Use the collector sample snapshot (inventory + Flow Logs + DNS + alerts). Expected statuses:

| Finding | `scenario_id` | Sample status |
| --- | --- | --- |
| VPC | `EC2_TO_RDS_VPC_CHECK` | `PASS` |
| Private IP | `EC2_TO_RDS_PRIVATE_IP_CHECK` | `PASS` |
| Security Group | `EC2_TO_RDS_SECURITY_GROUP_CHECK` | `FAIL` (RDS inbound blocks EC2) |
| NACL | `EC2_TO_RDS_NACL_CHECK` | `PASS` |
| Flow Logs | `EC2_TO_RDS_FLOW_LOG_CHECK` | `FAIL` (ACCEPT + REJECT) |
| DNS | `EC2_TO_RDS_DNS_CHECK` | `PASS` |
| Combined connectivity | `EC2_TO_RDS_CONNECTIVITY` | `FAIL` |
| High CPU | `EC2_HIGH_CPU_CHECK` | `FAIL` (92.4% ≥ 85%) |

Summary shape: `total_findings: 8`. `confirmed` counts `FAIL` findings (SG, Flow Logs, combined, CPU → typically `4`). `suspected` counts `UNKNOWN`.

If you pass only `sample_aws_inventory.json`:

- Flow Logs → `UNKNOWN`
- DNS resolution → `UNKNOWN` (VPC DNS flags may still PASS; overall DNS is `UNKNOWN`)
- High CPU → `UNKNOWN`
- Combined connectivity → `UNKNOWN` or `FAIL` depending on other checks

```json
{
  "findings": [
    { "scenario_id": "EC2_TO_RDS_VPC_CHECK", "status": "PASS", "severity": "INFO" },
    { "scenario_id": "EC2_TO_RDS_PRIVATE_IP_CHECK", "status": "PASS", "severity": "INFO" },
    { "scenario_id": "EC2_TO_RDS_SECURITY_GROUP_CHECK", "status": "FAIL", "severity": "HIGH" },
    { "scenario_id": "EC2_TO_RDS_NACL_CHECK", "status": "PASS", "severity": "INFO" },
    { "scenario_id": "EC2_TO_RDS_FLOW_LOG_CHECK", "status": "FAIL", "severity": "HIGH" },
    { "scenario_id": "EC2_TO_RDS_DNS_CHECK", "status": "PASS", "severity": "INFO" },
    { "scenario_id": "EC2_TO_RDS_CONNECTIVITY", "status": "FAIL", "severity": "HIGH" },
    { "scenario_id": "EC2_HIGH_CPU_CHECK", "status": "FAIL", "severity": "HIGH" }
  ],
  "summary": {
    "total_findings": 8,
    "confirmed": 4,
    "suspected": 0
  }
}
```

`FAIL` increases `confirmed`. `UNKNOWN` increases `suspected`. `PASS` increases only `total_findings`.

Every stored finding is built by `build_finding()` and contains `scenario_id`, `title`, `status`, `severity`, `confidence`, `affected_resources`, `evidence`, `missing_information`, `root_cause`, and `recommended_fix`.

## What is implemented

| Step | Function | Called by `analyze_snapshot()` | Sample result |
| --- | --- | --- | --- |
| Index resources | `index_snapshot()` | Yes | Groups, subnets, VPCs, NACLs, `flow_logs`, `dns_lookups`, `alerts` |
| Pick the EC2 and PostgreSQL pair | `identify_ec2_and_rds_targets()` | Yes | One pair |
| Same VPC | `check_same_vpc()` / `build_vpc_check_finding()` | Yes | `PASS` |
| Private IP inside subnet and VPC CIDR | `check_private_ips()` / `build_private_ip_finding()` | Yes | `PASS` |
| EC2 outbound and RDS inbound | `check_ec2_egress()`, `check_rds_ingress()` / `build_security_group_finding()` | Yes | `FAIL` |
| Network ACL path | `check_nacl_path()` / `build_nacl_finding()` | Yes | `PASS` |
| VPC Flow Logs | `check_vpc_flow_logs()` / `build_flow_logs_finding()` | Yes | `FAIL` |
| DNS | `check_ec2_rds_dns()` / `build_dns_finding()` | Yes | `PASS` |
| Combined connectivity | `assemble_ec2_rds_connectivity()` / `build_combined_connectivity_finding()` | Yes | `FAIL` |
| EC2 high CPU | `check_ec2_cpu_utilization()` / `build_cpu_finding()` | Yes | `FAIL` |

`build_security_group_finding()` stores both security-group checks as `EC2_TO_RDS_SECURITY_GROUP_CHECK`. Both sides must be `PASS`. A `FAIL` on either side wins. `UNKNOWN` is used when neither side is a confirmed block and a group, rule, or address could not be compared.

`check_nacl_path()` runs four directions because NACLs are stateless: EC2 outbound TCP 5432, RDS inbound TCP 5432, RDS outbound reply on 1024–65535, and EC2 inbound reply on 1024–65535. `build_nacl_finding()` stores that as `EC2_TO_RDS_NACL_CHECK`. All four must be `PASS`. A `FAIL` on the request path or the reply path wins. `UNKNOWN` is used when a subnet, NACL, or private IP is missing.

---

## 1. Index the snapshot

`index_snapshot()` copies `resources.vpcs`, `subnets`, `route_tables`, `security_groups`, `network_acls`, `ec2_instances`, and `rds_instances`. It also keeps top-level `alerts`, `flow_logs`, and `dns_lookups`, and builds lookup maps:

| Map | Key |
| --- | --- |
| `vpcs_by_id` | `vpc_id` |
| `subnets_by_id` | `subnet_id` |
| `route_tables_by_id` | `route_table_id` |
| `route_table_by_subnet` | `subnet_id` |
| `security_groups_by_id` | `group_id` |
| `nacl_by_subnet` | `subnet_id` |

EC2 and RDS objects stay as they were collected. Their security groups are not copied onto the instance. A later check reads `security_group_ids` on the instance, then loads the group with `security_groups_by_id[group_id]`.

The analyzer uses the normalized names, not the raw AWS API names. The collector normalizer already converts `GroupId` to `group_id`, `IpPermissions` to `ingress_rules`, `IpPermissionsEgress` to `egress_rules`, `FromPort` / `ToPort` to `from_port` / `to_port`, and `IpRanges[].CidrIp` / `UserIdGroupPairs[].GroupId` into one CIDR field and one security-group field per rule.

## 2. Identify the EC2 and PostgreSQL pair

`identify_ec2_and_rds_targets()` returns `(pairs, missing)`.

1. Keep dictionary items from `ec2_instances` and `rds_instances`.
2. Keep RDS rows whose `engine` is `postgres` or `postgresql`.
3. If either side is empty, return no pairs and a missing-resource message.
4. Prefer an EC2 with `target_db_endpoint`, or `tags.Role` equal to `application-server`. If none match, use every EC2 instance.
5. Match that server in this order: `target_db_endpoint` equals `endpoint`, then the same `vpc_id`, then the only PostgreSQL database in the snapshot.
6. If a server still has no database, record `Could not match EC2 ...`.

`analyze_snapshot()` currently discards the missing-resource list. Each returned tuple is the original EC2 dictionary and the original RDS dictionary, so `security_group_ids`, `private_ip`, and `port` are still on them.

## 3. Same VPC

`check_same_vpc()` compares `ec2["vpc_id"]` with `rds["vpc_id"]` only. It does not look at peering or a Transit Gateway.

| Status | When |
| --- | --- |
| `PASS` | Both ids exist and are equal. |
| `FAIL` | Both ids exist and differ. Evidence says peering or a Transit Gateway would be required. |
| `UNKNOWN` | Either id is missing or blank. |

`build_vpc_check_finding()` stores that result as `EC2_TO_RDS_VPC_CHECK`.

| Status | Severity | Confidence | Evidence |
| --- | --- | --- | --- |
| `PASS` | `INFO` | `1.0` | `EC2 and RDS belong to the same VPC.` |
| `FAIL` | `HIGH` | `1.0` | The `[FAIL]` line from the check |
| `UNKNOWN` | `LOW` | `0.4` | The check evidence, plus `missing_information` |

The sample pair shares `vpc-0a1b2c3d4e5f00001`, so this finding is `PASS`.

## 4. Private IP validation

`check_private_ips()` evaluates the EC2 address and the RDS address separately, then combines them. `FAIL` wins over `UNKNOWN`. Both sides must be valid and inside their known CIDRs before the pair is `PASS`.

For each address, `_evaluate_private_ip()`:

1. Reads `private_ip`.
2. A missing or blank value is `UNKNOWN`.
3. A value that `ipaddress.ip_address` rejects is `FAIL`.
4. When the subnet CIDR is known, the address must fall inside it. EC2 uses `subnet_id`. RDS uses `primary_subnet_id`, then `subnet_id`, then the first `subnet_ids` entry.
5. When the VPC `cidr_block` is known, the address must fall inside it.
6. A missing subnet id or missing CIDR is recorded in `missing_information`. That gap alone is not `FAIL`.

`build_private_ip_finding()` stores the result as `EC2_TO_RDS_PRIVATE_IP_CHECK`. A `PASS` evidence line is:

`EC2 and RDS private IP addresses are valid and belong to their subnet and VPC CIDRs.`

A `FAIL` finding keeps only evidence lines that start with `[FAIL]`.

On the sample, `10.0.11.24` is inside `10.0.11.0/24` and `10.0.0.0/16`. `10.0.21.45` is inside `10.0.21.0/24` and `10.0.0.0/16`. The finding is `PASS`.

## 5. EC2 outbound security group

`check_ec2_egress(ec2, rds, indexed)` asks whether any security group on the EC2 instance allows TCP to the RDS port. `analyze_snapshot()` calls it for every pair.

It reads `ec2["security_group_ids"]` with `_security_group_id_list()`, looks up every id in `security_groups_by_id`, and walks `egress_rules`. One attached group is enough, because security-group allows are a union.

A rule can allow the path only when all of these are true:

1. The rule is a dictionary and `_ingress_rule_incomplete()` is false. `protocol`, `from_port`, and `to_port` must all be present. This helper is shared with the inbound check. A missing `protocol` must not be treated as all traffic.
2. `matches_tcp()` accepts the protocol (`tcp`, `6`, or all traffic such as `-1`).
3. `port_in_range()` accepts `_listen_port(rds)`. That is `rds["port"]` when it is a real TCP port, otherwise `5432`.
4. The destination reaches the RDS. `destination_security_group_id` is one of the RDS security groups, or `destination_cidr` contains the RDS private IP. `0.0.0.0/0` counts, and so does a CIDR that covers the RDS subnet or VPC.

| Status | When |
| --- | --- |
| `PASS` | At least one complete egress rule allows the path. |
| `FAIL` | Every attached group and its rules were inspected, and none allow the path. |
| `UNKNOWN` | The EC2 group list is missing, a group id is not in the snapshot, a rule is incomplete, or a TCP rule's destination cannot be compared because the RDS groups or private IP are missing. |

The return dictionary has `status`, `port`, `ec2_security_group_ids`, `evidence`, and `missing_information`.

Sample outbound rule on `cloudsage-app-sg`:

```json
{
  "protocol": "tcp",
  "from_port": 5432,
  "to_port": 5432,
  "destination_cidr": null,
  "destination_security_group_id": "sg-0a1b2c3d4e5f00402"
}
```

That destination is the RDS group, so `check_ec2_egress()` returns `PASS`:

`[PASS] EC2 i-0a1b2c3d4e5f00501 security group sg-0a1b2c3d4e5f00401 allows outbound TCP 5432 to RDS security group sg-0a1b2c3d4e5f00402.`

An incomplete rule, such as ports and a destination with no `protocol`, is `UNKNOWN`. If that incomplete rule sits beside a complete allow, the complete allow still produces `PASS`.

## 6. RDS inbound security group

`check_rds_ingress(ec2, rds, indexed)` asks whether any security group on the RDS instance accepts TCP from this EC2 instance. `analyze_snapshot()` calls it for every pair.

It reads `rds["security_group_ids"]`, looks up every id, and walks `ingress_rules`. It does not stop at the first group. The same incomplete-rule helper runs before `matches_tcp()` and `port_in_range()`.

A complete TCP rule that covers the RDS port is an allow when either of these is true:

- `source_security_group_id` is one of the EC2 security groups, or
- `cidr_contains_ip()` shows that `source_cidr` contains the EC2 private IP. `0.0.0.0/0` contains that address when the address is valid.

| Status | When |
| --- | --- |
| `PASS` | At least one complete inbound rule allows this EC2 instance. |
| `FAIL` | Every attached RDS group and its rules were inspected, and none allow this EC2 instance. |
| `UNKNOWN` | An RDS group is missing, `ingress_rules` is missing or incomplete, or a TCP rule's source cannot be compared because the EC2 group ids or private IP are missing or invalid. |

The return dictionary has `status`, `port`, `ec2_security_group_ids`, `rds_security_group_ids`, `evidence`, and `missing_information`.

Sample inbound rule on `cloudsage-db-sg`:

```json
{
  "protocol": "tcp",
  "from_port": 5432,
  "to_port": 5432,
  "source_cidr": "10.0.99.0/24",
  "source_security_group_id": null
}
```

`10.0.11.24` is not inside `10.0.99.0/24`, and the rule does not name `sg-0a1b2c3d4e5f00401`. `check_rds_ingress()` returns `FAIL`:

`[FAIL] RDS cloudsage-prod-db has no ingress rule allowing TCP 5432 from EC2 i-0a1b2c3d4e5f00501.`

Outbound is allowed. Inbound is not. The database security group is what blocks this sample connection.

`build_security_group_finding()` combines those two results. The stored finding is `EC2_TO_RDS_SECURITY_GROUP_CHECK`, status `FAIL`, severity `HIGH`. Its evidence keeps the outbound `[PASS]` line and the inbound `[FAIL]` line. The root cause names the missing RDS inbound rule.

| Combined status | When |
| --- | --- |
| `PASS` | Egress and ingress are both `PASS`. Severity `INFO`. |
| `FAIL` | Either side is `FAIL`, including when the other side is `UNKNOWN`. Severity `HIGH`. |
| `UNKNOWN` | Neither side is `FAIL`, and at least one side could not be compared. Severity `LOW`. |

## Shared protocol, port, and CIDR helpers

| Helper | Role |
| --- | --- |
| `normalize_protocol_name()` | Maps `6` to `tcp` and `-1` to `all`. A `None` protocol also becomes `all`, which is why incomplete rules are rejected before this helper runs. |
| `matches_tcp()` | Accepts `tcp`, `6`, and all traffic. |
| `port_in_range()` | True when the port is inside `from_port`..`to_port`, or the protocol is all traffic, or both ports are `-1`. |
| `port_range_covers()` / `port_range_overlaps()` | Same port logic for a span. Used by the NACL helper. |
| `cidr_contains_ip()` | True when an IP is inside a CIDR. |
| `cidr_overlaps()` | True when two CIDRs overlap. |
| `_listen_port()` | RDS `port`, or `5432` when that field is missing or invalid. |
| `_security_group_id_list()` | Returns the id list and whether `security_group_ids` was a real list. |
| `_ingress_rule_incomplete()` | True when `protocol`, `from_port`, or `to_port` is missing. Used by both security-group checks. |

## 7. Network ACL path

`identify_subnet_nacls()` finds the NACL on the EC2 subnet and the NACL on the RDS subnet. On the sample that is `acl-0a1b2c3d4e5f00602` for the app subnet and `acl-0a1b2c3d4e5f00603` for the database subnet.

Because NACLs are stateless, `check_nacl_path()` runs four direction checks:

1. `check_ec2_nacl_outbound()` — EC2 subnet outbound TCP 5432 to the RDS address.
2. `check_rds_nacl_inbound()` — RDS subnet inbound TCP 5432 from the EC2 address.
3. `check_rds_nacl_outbound_response()` — RDS subnet outbound reply on ports 1024–65535 to the EC2 address.
4. `check_ec2_nacl_inbound_response()` — EC2 subnet inbound reply on ports 1024–65535 from the RDS address.

Each direction uses `evaluate_nacl_tcp_range()`, which sorts by `rule_number`, lets the first matching allow or deny win, and treats no match as an implicit deny. On the sample all four directions are allowed, so `check_nacl_path()` returns `PASS`.

`build_nacl_finding()` stores that result as `EC2_TO_RDS_NACL_CHECK`.

| Combined status | When |
| --- | --- |
| `PASS` | Request and reply are both allowed. Severity `INFO`. |
| `FAIL` | The request path or the reply path is blocked. Severity `HIGH`. Evidence keeps the `[FAIL]` lines. |
| `UNKNOWN` | Nothing is blocked, but a subnet, NACL, or private IP is missing. Severity `LOW`. |

## 8. VPC Flow Logs

Flow Logs come from `sample_vpc_flow_logs.json` (via the collector) as top-level `flow_logs`, not from the inventory file alone.

`find_ec2_rds_flow_logs()` keeps rows for EC2 → RDS on the database port, and reverse reply rows when present. `analyze_flow_log_actions()` classifies ACCEPT, REJECT, MIXED, NO_MATCH, NODATA, and SKIPDATA. `check_vpc_flow_logs()` turns that into PASS / FAIL / UNKNOWN. `build_flow_logs_finding()` stores `EC2_TO_RDS_FLOW_LOG_CHECK`.

| Status | When |
| --- | --- |
| `PASS` | ACCEPT only, no REJECT. Severity `INFO`. Confidence `0.7` because ACCEPT does not prove the session succeeded. |
| `FAIL` | Any REJECT, including MIXED ACCEPT+REJECT. Severity `HIGH`. |
| `UNKNOWN` | No matching rows, empty `flow_logs`, NODATA, SKIPDATA, or missing private IPs. Severity `LOW`. |

On the sample, ACCEPT at the app ENI and REJECT at the db ENI produce `FAIL`. That lines up with the security-group inbound failure.

## 9. DNS diagnostics

DNS has three offline parts. Enabled VPC DNS flags do **not** prove the hostname resolves. A successful lookup does **not** prove the database accepted the connection. There is no live DNS query.

| Sub-check | Function | What it uses |
| --- | --- | --- |
| VPC DNS settings | `check_vpc_dns_settings()` | Inventory VPC `enable_dns_support` / `enable_dns_hostnames` |
| RDS endpoint data | `check_rds_endpoint_data()` | RDS `endpoint` + identity (`db_instance_id`) |
| Offline resolution | `check_rds_endpoint_resolution()` | Top-level `dns_lookups` matched to the endpoint hostname |

`check_ec2_rds_dns()` combines those three. `build_dns_finding()` stores `EC2_TO_RDS_DNS_CHECK`.

| Overall DNS status | When |
| --- | --- |
| `PASS` | All three sub-checks PASS. |
| `FAIL` | Any mandatory sub-check FAIL (disabled VPC DNS flags, unusable hostname, resolution failure, or invalid DNS response). |
| `UNKNOWN` | Nothing FAILs, but evidence is missing/incomplete (for example no `dns_lookups`), or resolved IP differs from reference IP (investigate; not automatic FAIL). |

Inventory VPC DNS flags and offline `dns_lookups` are separate: flags can PASS while resolution is UNKNOWN/FAIL.

## 10. Combined EC2-to-RDS connectivity diagnosis

`assemble_ec2_rds_connectivity()` (and `check_ec2_rds_connectivity()`) roll up:

1. VPC connectivity  
2. Private IP validation  
3. Security Group  
4. NACL  
5. VPC Flow Logs  
6. DNS resolution  

`build_combined_connectivity_finding()` stores `EC2_TO_RDS_CONNECTIVITY`. Evidence lists each check’s status. `FAIL` wins; `PASS` only when every check PASSes; otherwise `UNKNOWN`. High CPU is **not** included in this rollup.

On the full sample, SG FAIL + Flow Logs FAIL → combined `FAIL`, with root cause text covering rejected traffic / security-group block as applicable.

## 11. EC2 high CPU utilization

Separate from connectivity. Uses offline CloudWatch alert rows in `alerts` where `metric_name` is `CPUUtilization` and `resource_id` matches the EC2 `instance_id`.

`check_ec2_cpu_utilization()` compares `current_value` to the alert `threshold` (default `DEFAULT_EC2_CPU_THRESHOLD` = `85.0` when threshold is omitted). `build_cpu_finding()` stores `EC2_HIGH_CPU_CHECK`.

| Status | When |
| --- | --- |
| `PASS` | Numeric value below threshold and not ALARM. Severity `INFO`. |
| `FAIL` | Value ≥ threshold (sample: `92.4` ≥ `85.0`). Severity `HIGH`. |
| `UNKNOWN` | No matching alert, missing `current_value`, or inconsistent ALARM vs value. Severity `LOW`. |

Does not identify which process caused the load. Live collector alarms may omit `current_value` → expect `UNKNOWN` until that field is present.

## Running the sample end-to-end

```bash
cd collectors/aws-python
python -m src.main
```

Then analyze that snapshot from the same directory (package imports require it):

```powershell
python -c "from src.sample_collector import collect_sample_snapshot; import sys; sys.path.insert(0, r'..\..\diagnostics\python\src'); import analyzer; r=analyzer.analyze_snapshot(collect_sample_snapshot()); print([(f['scenario_id'], f['status']) for f in r['findings']]); print(r['summary'])"
```

Do not `import sample_collector` as a loose module from another folder; relative imports will fail.

## Tests

```bash
cd diagnostics/python
python -m unittest discover -s tests -v
```

Covered areas include Flow Logs, DNS checks/integration/validation, combined connectivity engine scenarios, and EC2 CPU PASS/FAIL/UNKNOWN plus `analyze_snapshot` integration.

## What is not done yet

1. Docs for wiring findings into the Spring Boot API / React dashboard (backend/UI consumption).
2. Optional live enrichment of CloudWatch `current_value` for CPU alarms when only `StateValue` is present from `describe_alarms`.
