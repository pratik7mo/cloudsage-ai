# Phase 2 – PostgreSQL database design

**Status:** Step 2 design accepted; Step 3 DDL is in `schema_diagnostic_runs.sql`  
**Goal:** Persist `analyze_snapshot()` results for history and retrieval without changing analyzer logic.

## Design principles

1. One **diagnostic run** per `analyze_snapshot()` call.
2. Each run has many **findings** (today: 8 per EC2–RDS pair).
3. Evidence, missing information, and affected resources are stored as child rows (queryable, ordered).
4. Analyzer stays DB-free; persistence is a separate Python layer.
5. Saves use a **single transaction** (all-or-nothing per run).
6. Existing draft tables (`aws_resources`, `cloud_alerts`, `diagnostic_reports`) remain for inventory/alert history but are **not** the persistence target for Phase 2 analyzer findings. New tables below replace `diagnostic_reports` for structured findings.

## Entity relationship overview

```text
diagnostic_runs 1──* diagnostic_findings
                         │
                         ├──* finding_affected_resources
                         ├──* finding_evidence
                         └──* finding_missing_information
```

Optional later: link `diagnostic_runs` to inventory snapshots or `cloud_alerts`. Not required for Phase 2 MVP.

## Entities

### 1. `diagnostic_runs`

One row = one analyzer execution.

| Column | Type | Null | Constraints / notes |
| --- | --- | --- | --- |
| `id` | `BIGSERIAL` | NO | **PK** |
| `account_id` | `VARCHAR(32)` | NO | From result `account_id` |
| `region` | `VARCHAR(32)` | NO | From result `region` |
| `source_mode` | `VARCHAR(32)` | NO | `sample` / `live` / `unknown` |
| `engine` | `VARCHAR(64)` | NO | Default `'deterministic-python'` |
| `schema_version` | `VARCHAR(32)` | YES | Snapshot schema if available |
| `total_findings` | `INTEGER` | NO | From `summary.total_findings`; `CHECK (>= 0)` |
| `confirmed` | `INTEGER` | NO | From `summary.confirmed` (FAIL count); `CHECK (>= 0)` |
| `suspected` | `INTEGER` | NO | From `summary.suspected` (UNKNOWN count); `CHECK (>= 0)` |
| `snapshot_collected_at` | `TIMESTAMPTZ` | YES | From snapshot `collected_at` when present |
| `snapshot_json` | `JSONB` | YES | Optional full snapshot for replay (nullable to keep rows light) |
| `result_json` | `JSONB` | YES | Optional full analyzer result (audit / debug) |
| `created_at` | `TIMESTAMPTZ` | NO | Default `NOW()` |

**Indexes**

- `idx_diagnostic_runs_created_at` on `(created_at DESC)` — latest runs
- `idx_diagnostic_runs_account_region` on `(account_id, region, created_at DESC)`

**Notes**

- No unique business key beyond `id` (multiple runs for the same account/region are expected history).
- `confirmed` / `suspected` are denormalized from summary for fast listing; source of truth for detail remains findings rows.

---

### 2. `diagnostic_findings`

One row = one finding from `build_finding()`.

| Column | Type | Null | Constraints / notes |
| --- | --- | --- | --- |
| `id` | `BIGSERIAL` | NO | **PK** |
| `run_id` | `BIGINT` | NO | **FK** → `diagnostic_runs(id)` **ON DELETE CASCADE** |
| `scenario_id` | `VARCHAR(128)` | NO | e.g. `EC2_TO_RDS_SECURITY_GROUP_CHECK` |
| `title` | `VARCHAR(255)` | NO | |
| `status` | `VARCHAR(16)` | NO | `CHECK (status IN ('PASS','FAIL','UNKNOWN'))` |
| `severity` | `VARCHAR(16)` | NO | e.g. `INFO`, `LOW`, `HIGH` |
| `confidence` | `NUMERIC(4,2)` | YES | Analyzer float rounded to 2 decimals; `CHECK` 0–1 if set |
| `root_cause` | `TEXT` | NO | |
| `recommended_fix` | `TEXT` | NO | |
| `sequence_no` | `INTEGER` | NO | Order within the run (0-based or 1-based); `CHECK (>= 0)` |
| `created_at` | `TIMESTAMPTZ` | NO | Default `NOW()` |

**Indexes**

- `idx_findings_run_id` on `(run_id)`
- `idx_findings_run_status` on `(run_id, status)`
- `idx_findings_status` on `(status)` — FAIL / UNKNOWN queries
- `idx_findings_scenario` on `(scenario_id)`
- `UNIQUE (run_id, sequence_no)` — stable ordering per run

**Known `scenario_id` values (application-level, not DB enum)**

- `EC2_TO_RDS_VPC_CHECK`
- `EC2_TO_RDS_PRIVATE_IP_CHECK`
- `EC2_TO_RDS_SECURITY_GROUP_CHECK`
- `EC2_TO_RDS_NACL_CHECK`
- `EC2_TO_RDS_FLOW_LOG_CHECK`
- `EC2_TO_RDS_DNS_CHECK`
- `EC2_TO_RDS_CONNECTIVITY`
- `EC2_HIGH_CPU_CHECK`

---

### 3. `finding_affected_resources`

One row = one entry in finding `affected_resources[]`.

| Column | Type | Null | Constraints / notes |
| --- | --- | --- | --- |
| `id` | `BIGSERIAL` | NO | **PK** |
| `finding_id` | `BIGINT` | NO | **FK** → `diagnostic_findings(id)` **ON DELETE CASCADE** |
| `resource_type` | `VARCHAR(64)` | NO | e.g. `ec2_instance`, `rds_instance` |
| `resource_id` | `VARCHAR(255)` | NO | AWS id / name used by analyzer |
| `sequence_no` | `INTEGER` | NO | Order in the list; `CHECK (>= 0)` |
| `attributes` | `JSONB` | NO | Default `'{}'` — extra keys (`vpc_id`, `private_ip`, `threshold`, …) |

**Indexes**

- `idx_far_finding_id` on `(finding_id)`
- `idx_far_resource_id` on `(resource_id)` — resource-specific history
- `idx_far_type_resource` on `(resource_type, resource_id)`
- `UNIQUE (finding_id, sequence_no)`

**Why JSONB `attributes`?**  
Affected resource objects are not uniform (CPU findings add metric fields; SG findings add security group lists). Core identity is typed columns; the rest is flexible JSON without schema churn.

---

### 4. `finding_evidence`

One row = one string in finding `evidence[]`.

| Column | Type | Null | Constraints / notes |
| --- | --- | --- | --- |
| `id` | `BIGSERIAL` | NO | **PK** |
| `finding_id` | `BIGINT` | NO | **FK** → `diagnostic_findings(id)` **ON DELETE CASCADE** |
| `sequence_no` | `INTEGER` | NO | Preserve list order; `CHECK (>= 0)` |
| `evidence_text` | `TEXT` | NO | |

**Indexes**

- `idx_fe_finding_id` on `(finding_id)`
- `UNIQUE (finding_id, sequence_no)`

---

### 5. `finding_missing_information`

One row = one string in finding `missing_information[]`.

| Column | Type | Null | Constraints / notes |
| --- | --- | --- | --- |
| `id` | `BIGSERIAL` | NO | **PK** |
| `finding_id` | `BIGINT` | NO | **FK** → `diagnostic_findings(id)` **ON DELETE CASCADE** |
| `sequence_no` | `INTEGER` | NO | `CHECK (>= 0)` |
| `missing_text` | `TEXT` | NO | |

**Indexes**

- `idx_fmi_finding_id` on `(finding_id)`
- `UNIQUE (finding_id, sequence_no)`

Empty analyzer lists → zero child rows (not a placeholder row).

---

## Relationship summary

| Parent | Child | FK | Delete rule |
| --- | --- | --- | --- |
| `diagnostic_runs` | `diagnostic_findings` | `findings.run_id` | `ON DELETE CASCADE` |
| `diagnostic_findings` | `finding_affected_resources` | `finding_id` | `ON DELETE CASCADE` |
| `diagnostic_findings` | `finding_evidence` | `finding_id` | `ON DELETE CASCADE` |
| `diagnostic_findings` | `finding_missing_information` | `finding_id` | `ON DELETE CASCADE` |

Deleting a run removes all nested findings and evidence.

---

## Mapping: analyzer JSON → tables

| Analyzer field | Table.column |
| --- | --- |
| result.`account_id` | `diagnostic_runs.account_id` |
| result.`region` | `diagnostic_runs.region` |
| result.`source_mode` | `diagnostic_runs.source_mode` |
| result.`summary.total_findings` | `diagnostic_runs.total_findings` |
| result.`summary.confirmed` | `diagnostic_runs.confirmed` |
| result.`summary.suspected` | `diagnostic_runs.suspected` |
| finding.`scenario_id` | `diagnostic_findings.scenario_id` |
| finding.`title` | `diagnostic_findings.title` |
| finding.`status` | `diagnostic_findings.status` |
| finding.`severity` | `diagnostic_findings.severity` |
| finding.`confidence` | `diagnostic_findings.confidence` |
| finding.`root_cause` | `diagnostic_findings.root_cause` |
| finding.`recommended_fix` | `diagnostic_findings.recommended_fix` |
| finding.`affected_resources[i]` | `finding_affected_resources` (+ `attributes` JSONB) |
| finding.`evidence[i]` | `finding_evidence.evidence_text` |
| finding.`missing_information[i]` | `finding_missing_information.missing_text` |

---

## Retrieval queries (Step 8 targets)

| Need | Approach |
| --- | --- |
| Latest runs | `SELECT * FROM diagnostic_runs ORDER BY created_at DESC LIMIT n` |
| Findings by run | `WHERE run_id = ? ORDER BY sequence_no` |
| FAIL findings | `WHERE status = 'FAIL'` (optionally join runs) |
| UNKNOWN findings | `WHERE status = 'UNKNOWN'` |
| Resource-specific | Join `finding_affected_resources` on `resource_id` |

---

## Coexistence with existing `schema.sql`

| Existing table | Phase 2 role |
| --- | --- |
| `aws_resources` | Keep for inventory catalog (collector/backend); not written by analyzer persistence MVP |
| `cloud_alerts` | Keep for alert history; optional future FK from runs |
| `diagnostic_reports` | **Legacy / unused by new flow** — do not write new analyzer findings here |

Step 3 will add the five new tables (new migration file preferred, e.g. `schema_diagnostic_runs.sql`) without dropping legacy tables unless we explicitly decide to.

---

## Out of scope for this design

- Docker / Compose
- Live AWS calls
- Changing `analyzer.py` finding shape
- Spring Boot API wiring (later)
- Full inventory snapshot normalization into `aws_resources` as part of every run (optional later)

---

## Step 3 status

DDL file: `schema_diagnostic_runs.sql`  
Setup: `setup_phase2_schema.ps1` / `database/README.md`

Creates:

1. `diagnostic_runs`
2. `diagnostic_findings`
3. `finding_affected_resources`
4. `finding_evidence`
5. `finding_missing_information`

plus indexes and check constraints listed above.
