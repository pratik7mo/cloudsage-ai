# Native Setup Guide (No Docker)

Each component runs directly using native OS installations.

## Prerequisites

- **Terraform CLI** (for `infrastructure/terraform`)
- **PostgreSQL** (local service or AWS RDS)
- **Python 3.11+** with `venv` (for `collectors/aws-python` and `diagnostics/python`)
- **Java 17+ & Maven** (for `backend/spring-boot`)
- **Node.js 18+ & npm** (for `frontend/react-dashboard`)

## Component Quick Start

### 1. Database (`database/`)
Create a PostgreSQL database named `cloudsage` and apply `database/schema.sql`:
```bash
psql -U postgres -d cloudsage -f database/schema.sql
```

### 2. Collectors (`collectors/aws-python/`)
```bash
cd collectors/aws-python
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m src.main
```

### 3. Diagnostics (`diagnostics/python/`)
```bash
cd diagnostics/python
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m src.analyzer
```

### 4. Backend (`backend/spring-boot/`)
```bash
cd backend/spring-boot
mvn spring-boot:run
```

### 5. Frontend (`frontend/react-dashboard/`)
```bash
cd frontend/react-dashboard
npm install
npm run dev
```

### 6. Infrastructure (`infrastructure/terraform/`)
```bash
cd infrastructure/terraform
terraform init
terraform plan
```
