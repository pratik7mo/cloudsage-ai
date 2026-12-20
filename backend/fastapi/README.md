# Backend (Python FastAPI)

Python FastAPI REST API for CloudSage AI. Integrates directly with `collectors/aws-python`, `diagnostics/python/src/analyzer.py`, and PostgreSQL persistence (`diagnostics/python/src/db/`).

## Setup & Run (Windows PowerShell, no Docker)

```powershell
cd d:\AWSCloudAI\cloudsage-ai\backend\fastapi
python -m pip install -r requirements.txt
copy .env.example .env
# Edit .env with your PostgreSQL DATABASE_URL password (or reuse diagnostics/python/.env)
uvicorn app.main:app --reload --port 8080
# or if Scripts is not on PATH:
python -m uvicorn app.main:app --reload --port 8080
```

Interactive Swagger docs: `http://localhost:8080/docs`

## Endpoints

- `GET /api/health` — API + PostgreSQL health check
- `GET /api/diagnostics/runs` — List persisted diagnostic runs
- `GET /api/diagnostics/runs/latest` — Latest run with hydrated findings
- `GET /api/diagnostics/runs/{run_id}` — Specific run by ID
- `GET /api/diagnostics/findings` — Filter findings (`status`, `run_id`, `resource_id`)
- `POST /api/diagnostics/run` — Collect snapshot, run `analyzer.py`, and save to PostgreSQL
- `GET /api/resources` — Normalized AWS resources from the latest snapshot
- `GET /api/alerts` — CloudWatch alerts from the latest snapshot
- `GET /api/incidents` — `FAIL` and `UNKNOWN` findings formatted as active incidents

## Tests

```powershell
cd d:\AWSCloudAI\cloudsage-ai\backend\fastapi
python -m unittest discover -s tests -v
```
