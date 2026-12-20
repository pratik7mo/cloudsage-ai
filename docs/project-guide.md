# CloudSage AI — Terraform vs. Sample Data & Component Guide

## Terraform vs. Sample Data

Although both live in the repository, they serve completely different purposes:

| Folder / File | Purpose | When It Is Used |
| --- | --- | --- |
| `infrastructure/terraform/*.tf` | **Infrastructure as Code (IaC)** — provisions real AWS resources (IAM roles, S3 buckets, RDS PostgreSQL, etc.) via Terraform CLI. | When deploying or managing actual AWS infrastructure. |
| `sample-data/sample_aws_inventory.json` | **Mock AWS resource inventory** — simulates what Python + Boto3 discovers when scanning an AWS account (EC2, RDS, S3). | Local offline development and testing without live AWS credentials. |
| `sample-data/sample_cloudwatch_alerts.json` | **Mock CloudWatch alerts** — simulates active AWS alarms (e.g., high EC2 CPU, elevated RDS connections). | Local testing of the diagnostics engine, backend API, and UI. |

## How the Sample Data Flows Through CloudSage AI

1. **Collectors (`collectors/aws-python/src/main.py`)**
   - In offline mode (`USE_SAMPLE_DATA=true`), reads `sample-data/sample_aws_inventory.json` instead of calling AWS APIs via `boto3`.
   - In live mode (`USE_SAMPLE_DATA=false`), queries your real AWS account.
2. **Diagnostics (`diagnostics/python/src/analyzer.py`)**
   - Reads `sample-data/sample_cloudwatch_alerts.json` (or live alerts from PostgreSQL) and generates root-cause findings using a local LLM or AWS Bedrock.
3. **Database (`database/schema.sql`)**
   - Stores collected inventory in `aws_resources`, alerts in `cloud_alerts`, and AI findings in `diagnostic_reports`.
4. **Backend (`backend/fastapi/`)**
   - Python FastAPI exposes REST endpoints (such as `GET /api/health` and `GET /api/diagnostics/runs/latest`) to serve resource, alert, and diagnostic data.
5. **Frontend (`frontend/react-dashboard/`)**
   - React + Vite dashboard that visualizes cloud health, alerts, and diagnostic results.
