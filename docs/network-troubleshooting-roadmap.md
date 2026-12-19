# CloudSage AI — Network Troubleshooting Roadmap (Step-by-Step Guide)

This guide explains the exact step-by-step logic we are building inside `diagnostics/python/src/analyzer.py` for all four deterministic network troubleshooting rules.

All rules consume the **normalized snapshot** from `collect_snapshot()` (no file reading and no AWS API calls inside the rules) and return structured findings via `build_finding()`.

---

## Rule 1 — `EC2_RDS_CONNECTIVITY` (EC2-to-RDS Connectivity)

1. **Identify the application EC2 instance and PostgreSQL RDS instance.**
   - Look through `resources.ec2_instances` to find the application server (preferring `target_db_endpoint` or `tags.Role == "application-server"`, falling back to all EC2 instances).
   - Look through `resources.rds_instances` to find PostgreSQL databases (`engine == "postgres"` / `"postgresql"`).
   - Match each EC2 instance to its target RDS database by `target_db_endpoint == endpoint` (or by matching `vpc_id` if no endpoint is specified).
   - If either EC2 or PostgreSQL RDS is missing, record that in `missing_information` instead of guessing.

2. **Check whether they belong to the same VPC.**
   - Compare `ec2["vpc_id"]` and `rds["vpc_id"]`.
   - If both exist and match, record `[PASS]`.
   - If they differ, flag that cross-VPC routing (VPC Peering / Transit Gateway) would be required.
   - If either `vpc_id` is missing, record it in `missing_information`.

3. **Validate EC2 and RDS private IP addresses.**
   - Check that `ec2["private_ip"]` and `rds["private_ip"]` exist and are valid IP addresses (via `ipaddress.ip_address`).
   - Also check whether each private IP falls inside its subnet CIDR / VPC CIDR when available.
   - If an IP is missing or invalid, record it in `missing_information` so downstream Flow Log and CIDR checks handle it safely.

4. **Check available VPC Flow Logs as supporting evidence.**
   - Use `find_matching_flow_logs()` to search `snapshot["flow_logs"]` for traffic between `ec2["private_ip"]` and `rds["private_ip"]` on TCP port `5432` (handling both `"tcp"` and protocol `"6"`).
   - **Important rule**: Flow Logs only show whether traffic was `ACCEPT`ed or `REJECT`ed at a network interface. An `ACCEPT` log does **not** prove the database connection succeeded (for example, `ACCEPT` at the EC2 ENI can still be `REJECT`ed at the RDS ENI), and a `REJECT` log does **not** prove *which* Security Group or NACL blocked it.

5. **Generate the EC2-to-RDS connectivity finding.**
   - Return a finding with `scenario_id = "EC2_RDS_CONNECTIVITY"` summarizing the VPC check, private IP validation, Flow Log supporting evidence, any `missing_information`, `status` (`CONFIRMED` vs `SUSPECTED`), `severity`, `confidence`, `root_cause`, and `recommended_fix`.

---

## Rule 2 — `SECURITY_GROUP_VALIDATION` (Security Group Validation)

1. **Identify EC2 and RDS Security Groups.**
   - Read `ec2["security_group_ids"]` and `rds["security_group_ids"]`, and look up their full objects in `security_groups_by_id`.
   - Record any missing SG IDs in `missing_information`.

2. **Check EC2 outbound TCP 5432.**
   - Inspect each EC2 Security Group's `egress_rules` for TCP (`"tcp"`, `"6"`, or `"-1"`/`"all"`) covering port `5432` (or `rds["port"]`) toward the RDS Security Group or RDS IP/CIDR (`0.0.0.0/0` or matching subnet/VPC CIDR).

3. **Check RDS inbound TCP 5432.**
   - Inspect each RDS Security Group's `ingress_rules` for TCP (`"tcp"`, `"6"`, or `"-1"`/`"all"`) covering port `5432`.

4. **Validate source Security Group and CIDR rules.**
   - Verify whether any RDS ingress rule permits either:
     - `source_security_group_id` matching one of the EC2 Security Group IDs, **or**
     - `source_cidr` containing the EC2 private IP (or `0.0.0.0/0`).

5. **Generate the Security Group finding.**
   - Return a `SECURITY_GROUP_VALIDATION` finding via `build_finding()` reporting missing/insufficient EC2 egress or RDS ingress permissions (`CONFIRMED` when SG rules are present and fail; `SUSPECTED` / `UNKNOWN` if SG definitions are missing).

---

## Rule 3 — `NACL_VALIDATION` (NACL Validation)

1. **Identify the actual NACL associated with each subnet.**
   - Look up `nacl_by_subnet[ec2["subnet_id"]]` and `nacl_by_subnet[rds["primary_subnet_id"]]`.
   - Record missing subnet IDs or unassociated NACLs in `missing_information` (`UNKNOWN`).

2. **Check EC2 subnet outbound TCP 5432.**
   - Evaluate the EC2 subnet NACL's `egress=True` rules in ascending `rule_number` order (first match wins) for destination `rds["private_ip"]` on TCP `5432`.

3. **Check RDS subnet inbound TCP 5432.**
   - Evaluate the RDS subnet NACL's `egress=False` rules in ascending `rule_number` order for source `ec2["private_ip"]` on TCP `5432`.

4. **Check return traffic using ephemeral ports (`1024–65535`).**
   - Because NACLs are **stateless**, evaluate both:
     - RDS subnet NACL outbound (`egress=True`) to `ec2["private_ip"]` on `1024–65535`.
     - EC2 subnet NACL inbound (`egress=False`) from `rds["private_ip"]` on `1024–65535`.
   - Distinguish `ALLOWED`, `DENIED` (explicit deny rule), `IMPLICIT_DENY` (no matching allow rule before `*`), and `UNKNOWN` (missing NACL/IP).

5. **Generate the NACL finding.**
   - Return a `NACL_VALIDATION` finding via `build_finding()` whenever any forward or ephemeral return check is `DENIED`, `IMPLICIT_DENY`, or `UNKNOWN`.

---

## Rule 4 — `DNS_VALIDATION` (DNS Validation)

1. **Identify the VPC.**
   - Look up the VPC(s) in `resources.vpcs` (especially the VPC hosting EC2 and RDS).

2. **Check `enableDnsSupport`.**
   - Inspect `vpc.get("enable_dns_support")` (normalized from AWS `enableDnsSupport`).

3. **Check `enableDnsHostnames`.**
   - Inspect `vpc.get("enable_dns_hostnames")` (normalized from AWS `enableDnsHostnames`).

4. **Generate the DNS finding.**
   - If either flag is `False`, report `DNS_VALIDATION` explaining why private RDS hostnames cannot resolve.
   - If VPC records or DNS fields are missing (`None`), report `UNKNOWN` in `status`/evidence without inventing a DNS failure.
