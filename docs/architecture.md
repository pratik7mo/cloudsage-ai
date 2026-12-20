# CloudSage AI Architecture

## Overview

CloudSage AI collects AWS resource state, CloudWatch alarms/metrics, and log signals, persists normalized snapshots to PostgreSQL, runs automated diagnostics (deterministic checks + Local LLM / AWS Bedrock analysis), and surfaces actionable remediation guidance through a Python FastAPI service and React dashboard.

## Data Flow

1. **Collectors (`collectors/aws-python`)**: Python + Boto3 scripts query AWS APIs (or load `sample-data/` in offline mode) and output structured telemetry.
2. **Database (`database/`)**: PostgreSQL stores resources, alerts, diagnostic findings, and remediation history.
3. **Diagnostics (`diagnostics/python`)**: Analyzes incidents and generates root-cause summaries via a local LLM or AWS Bedrock.
4. **Backend (`backend/fastapi`)**: Python FastAPI REST API exposes resources, alerts, diagnostic runs, and incidents to the UI.
5. **Frontend (`frontend/react-dashboard`)**: React dashboard displays cloud health, active incidents, and remediation steps.
6. **Infrastructure (`infrastructure/terraform`)**: Provisions supporting AWS resources (IAM read-only roles, RDS PostgreSQL, S3 buckets, etc.).
