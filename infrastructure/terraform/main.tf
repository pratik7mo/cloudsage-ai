# Core AWS infrastructure definitions for CloudSage AI
# Add modules/resources here for:
# - Read-only IAM role/policy for Python Boto3 collectors
# - S3 bucket for diagnostic reports and log archives
# - Optional AWS RDS PostgreSQL instance for cloud deployment

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
