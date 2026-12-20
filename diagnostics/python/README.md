# Diagnostics Engine (Python)

Deterministic network diagnostics for CloudSage AI. `analyze_snapshot()` reads a
**normalized collector snapshot** (not a raw inventory file alone) and returns
structured findings for EC2-to-RDS connectivity.

## Setup

```bash
cd diagnostics/python
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Important: include Flow Logs, DNS lookups, and alerts

`sample-data/sample_aws_inventory.json` does **not** contain Flow Logs, DNS
lookups, or CloudWatch alerts.

Those live in:

- `sample-data/sample_vpc_flow_logs.json` → top-level `flow_logs`
- `sample-data/sample_dns_lookups.json` → top-level `dns_lookups`
- `sample-data/sample_cloudwatch_alerts.json` → top-level `alerts`

The sample collector merges them into one snapshot. If you pass inventory alone,
Flow Logs, DNS resolution, and High CPU findings are **UNKNOWN**. That is expected.

## Collect a sample snapshot (supported command)

Run the collector as a package from its project directory (relative imports require this):

```bash
cd collectors/aws-python
python -m src.main
python -m src.main --json
```

Do **not** run `import sample_collector` as a loose script from another folder.
That raises a relative-import error (`from .normalizer import ...`).

## Analyze the sample end-to-end

From `collectors/aws-python` (so `src.*` imports work), point Python at the
diagnostics package and analyze the collector snapshot:

```bash
cd collectors/aws-python
python -c "from src.sample_collector import collect_sample_snapshot; import sys; sys.path.insert(0, r'../../diagnostics/python/src'); import analyzer; import json; print(json.dumps(analyzer.analyze_snapshot(collect_sample_snapshot()), indent=2))"
```

On Windows, use the absolute diagnostics path if needed:

```powershell
cd d:\AWSCloudAI\cloudsage-ai\collectors\aws-python
python -c "from src.sample_collector import collect_sample_snapshot; import sys; sys.path.insert(0, r'd:\AWSCloudAI\cloudsage-ai\diagnostics\python\src'); import analyzer; r=analyzer.analyze_snapshot(collect_sample_snapshot()); print([(f['scenario_id'], f['status']) for f in r['findings']]); print(r['summary'])"
```

Expected sample findings (full collector snapshot):

| Finding | Status |
| --- | --- |
| `EC2_TO_RDS_VPC_CHECK` | PASS |
| `EC2_TO_RDS_PRIVATE_IP_CHECK` | PASS |
| `EC2_TO_RDS_SECURITY_GROUP_CHECK` | FAIL |
| `EC2_TO_RDS_NACL_CHECK` | PASS |
| `EC2_TO_RDS_FLOW_LOG_CHECK` | FAIL |
| `EC2_TO_RDS_DNS_CHECK` | PASS |
| `EC2_TO_RDS_CONNECTIVITY` | FAIL |
| `EC2_HIGH_CPU_CHECK` | FAIL |

Summary: `total_findings: 8`, `confirmed: 4`, `suspected: 0`.

See `docs/ec2-rds-implementation.md` for the full analysis flow.

## Database connection (Phase 2)

Persistence is separate from the analyzer (`src/db/`).

```powershell
cd d:\AWSCloudAI\cloudsage-ai\diagnostics\python
copy .env.example .env
# Edit .env and set DATABASE_URL with your real Postgres password
python -m pip install -r requirements.txt
python check_db.py
```

Expected: `"ok": true` and all five `diagnostic_*` / `finding_*` tables listed.

### Persist a diagnostic run to PostgreSQL

```powershell
cd d:\AWSCloudAI\cloudsage-ai\diagnostics\python
python run_and_save.py
python run_and_save.py --json
```

`run_and_save.py` collects the sample snapshot, runs `analyzer.analyze_snapshot()`, saves the run and findings in one transaction via `src/db/repository.py`, and prints the new `run_id`.

## Tests

```bash
cd diagnostics/python
python -m unittest discover -s tests -v
```

Collector tests (includes Flow Logs in the sample snapshot):

```bash
cd collectors/aws-python
python -m unittest tests.test_collector -v
```
