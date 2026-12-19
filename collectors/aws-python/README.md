# AWS Python Collectors

Collects AWS VPC/EC2/RDS/Security Group/NACL/Route Table inventory, CloudWatch alarms, and VPC Flow Logs into a single normalized schema.

- **Offline mode (`USE_SAMPLE_DATA=true`)**: Reads `sample-data/` JSON files.
- **Live mode (`USE_SAMPLE_DATA=false`)**: Queries AWS via `boto3` and normalizes the responses into the exact same JSON structure.

## Setup & Run

```bash
cd collectors/aws-python
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Summary output (defaults to USE_SAMPLE_DATA=true)
python -m src.main

# Full normalized JSON output
python -m src.main --json
```

## Tests

```bash
python -m unittest discover -s tests
```
