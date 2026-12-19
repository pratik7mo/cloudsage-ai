# Database (PostgreSQL)

Local PostgreSQL schema for CloudSage AI (**no Docker**).

## Databases and files

| File | Purpose |
| --- | --- |
| `schema.sql` | Legacy inventory/alert tables (`aws_resources`, `cloud_alerts`, `diagnostic_reports`) |
| `schema_diagnostic_runs.sql` | **Phase 2** diagnostic persistence tables |
| `phase2-diagnostic-schema-design.md` | Step 2 design document |
| `setup_phase2_schema.ps1` | Windows setup script (create DB + apply DDL) |

## Phase 2 tables

```text
diagnostic_runs
  └── diagnostic_findings
        ├── finding_affected_resources
        ├── finding_evidence
        └── finding_missing_information
```

## Prerequisites

- PostgreSQL installed and running locally (this machine has `postgresql-x64-18`).
- `psql` available (default: `C:\Program Files\PostgreSQL\18\bin\psql.exe`).
- A known postgres user password.

## Setup (Windows PowerShell)

```powershell
cd d:\AWSCloudAI\cloudsage-ai\database

# Option A: pass URL (recommended)
.\setup_phase2_schema.ps1 -DatabaseUrl "postgresql://postgres:YOUR_PASSWORD@localhost:5432/cloudsage"

# Option B: environment variable
$env:DATABASE_URL = "postgresql://postgres:YOUR_PASSWORD@localhost:5432/cloudsage"
.\setup_phase2_schema.ps1
```

The script will:

1. Create database `cloudsage` if missing  
2. Apply `schema.sql` (legacy tables)  
3. Apply `schema_diagnostic_runs.sql` (Phase 2 tables)  
4. List the five diagnostic tables  

## Manual setup

```powershell
$env:PGPASSWORD = "YOUR_PASSWORD"
& "C:\Program Files\PostgreSQL\18\bin\psql.exe" -U postgres -h localhost -d postgres -c "CREATE DATABASE cloudsage ENCODING 'UTF8' TEMPLATE template0;"
& "C:\Program Files\PostgreSQL\18\bin\psql.exe" -U postgres -h localhost -d cloudsage -f schema.sql
& "C:\Program Files\PostgreSQL\18\bin\psql.exe" -U postgres -h localhost -d cloudsage -f schema_diagnostic_runs.sql
```

If `cloudsage` already exists, skip `CREATE DATABASE` (or ignore the “already exists” error).

## Verify

```powershell
$env:PGPASSWORD = "YOUR_PASSWORD"
& "C:\Program Files\PostgreSQL\18\bin\psql.exe" -U postgres -h localhost -d cloudsage -c "\dt diagnostic*"
& "C:\Program Files\PostgreSQL\18\bin\psql.exe" -U postgres -h localhost -d cloudsage -c "\dt finding*"
```

## Connection string (Python Step 4+)

```text
DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@localhost:5432/cloudsage
```

Create `diagnostics/python/.env` from `.env.example` with your real password, then:

```powershell
cd d:\AWSCloudAI\cloudsage-ai\diagnostics\python
python -m src.db.connection
```

Example placeholder is also in `collectors/aws-python/.env.example`.

## Notes

- Analyzer does **not** write to the database; persistence arrives in Steps 4–7.
- Deleting a `diagnostic_runs` row cascades to findings, resources, evidence, and missing-information rows.
- `diagnostic_reports` (legacy) is not used by the new Phase 2 finding model.
