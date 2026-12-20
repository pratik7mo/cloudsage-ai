# CloudSage AI

An AWS Cloud Engineering & Cloud Support AIOps portfolio project built with native local tooling (no Docker required).

## Technology Stack

| Component | Technology | How It Runs |
| --- | --- | --- |
| Infrastructure | AWS + Terraform | Terraform CLI |
| Backend | Python + FastAPI | Uvicorn / Python |
| Frontend | React | Node.js + npm |
| Database | PostgreSQL | Local PostgreSQL / AWS RDS |
| Automation | Python + Boto3 | Python virtual environment |
| AI | Local LLM / optional AWS Bedrock | Direct integration |
| CI/CD | Jenkins / GitHub Actions | Native runners (no Docker) |

## Project Structure

```text
cloudsage-ai/
├── infrastructure/
│   └── terraform/          # AWS infrastructure-as-code (VPC, IAM, RDS, etc.)
├── collectors/
│   └── aws-python/         # Boto3 collectors for AWS inventory, logs, and metrics
├── diagnostics/
│   └── python/             # Rule-based + LLM/Bedrock root-cause diagnostics
├── backend/
│   └── fastapi/            # Python FastAPI REST API & orchestration service
├── frontend/
│   └── react-dashboard/    # React monitoring and diagnostics dashboard
├── database/               # PostgreSQL schemas and migrations
├── sample-data/            # Sample AWS payloads for offline development
├── docs/                   # Architecture and native setup documentation
└── README.md
```

## Getting Started

See [docs/setup-guide.md](docs/setup-guide.md) for step-by-step native setup instructions and [docs/architecture.md](docs/architecture.md) for system design details.
