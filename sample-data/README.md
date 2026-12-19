# Sample Data

Offline JSON datasets for `ap-south-1` used to test CloudSage AI collectors, diagnostics, backend, and dashboard without live AWS credentials:

- `sample_aws_inventory.json`: Simulated VPC, subnets, route tables, security groups, network ACLs, EC2 instance, and RDS PostgreSQL instance (including a simulated EC2-to-RDS security group block). VPC includes `enable_dns_support` and `enable_dns_hostnames`.
- `sample_cloudwatch_alerts.json`: Simulated CloudWatch alarms aligned to the sample EC2 and RDS resources.
- `sample_vpc_flow_logs.json`: Simulated VPC Flow Log records showing accepted API traffic and rejected TCP 5432 DB packets at the RDS ENI.
- `sample_dns_lookups.json`: Offline DNS resolution evidence for the sample RDS endpoint (`cloudsage-prod-db.c1example23.ap-south-1.rds.amazonaws.com` → `10.0.21.45`). Separate from VPC DNS configuration flags.
