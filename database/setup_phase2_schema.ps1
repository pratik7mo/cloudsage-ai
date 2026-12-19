# Apply Phase 2 diagnostic schema to local PostgreSQL (no Docker).
# Usage:
#   .\setup_phase2_schema.ps1
#   .\setup_phase2_schema.ps1 -DatabaseUrl "postgresql://postgres:YOUR_PASSWORD@localhost:5432/cloudsage"
#
# Or set env var:
#   $env:DATABASE_URL = "postgresql://postgres:YOUR_PASSWORD@localhost:5432/cloudsage"

param(
    [string]$DatabaseUrl = $env:DATABASE_URL,
    [string]$PsqlPath = "C:\Program Files\PostgreSQL\18\bin\psql.exe"
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

if (-not (Test-Path $PsqlPath)) {
    $found = Get-Command psql -ErrorAction SilentlyContinue
    if ($found) {
        $PsqlPath = $found.Source
    } else {
        throw "psql not found. Install PostgreSQL or pass -PsqlPath."
    }
}

if (-not $DatabaseUrl) {
    Write-Host "DATABASE_URL not set."
    Write-Host "Example: postgresql://postgres:YOUR_PASSWORD@localhost:5432/cloudsage"
    $DatabaseUrl = Read-Host "Enter DATABASE_URL"
}

if ($DatabaseUrl -notmatch '^postgres(ql)?://([^:]+):([^@]+)@([^:/]+):?(\d+)?/([^?]+)') {
    throw "DATABASE_URL must look like postgresql://user:password@host:5432/cloudsage"
}

$user = $Matches[2]
$password = $Matches[3]
$hostName = $Matches[4]
$port = if ($Matches[5]) { $Matches[5] } else { "5432" }
$dbName = $Matches[6]

$env:PGPASSWORD = $password

Write-Host "Ensuring database '$dbName' exists..."
$exists = & $PsqlPath -U $user -h $hostName -p $port -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = '$dbName';"
if (-not $exists) {
    & $PsqlPath -U $user -h $hostName -p $port -d postgres -c "CREATE DATABASE $dbName ENCODING 'UTF8' TEMPLATE template0;"
    Write-Host "Created database $dbName."
} else {
    Write-Host "Database $dbName already exists."
}

Write-Host "Applying legacy schema.sql (optional inventory/alert tables)..."
& $PsqlPath -U $user -h $hostName -p $port -d $dbName -v ON_ERROR_STOP=1 -f (Join-Path $scriptDir "schema.sql")

Write-Host "Applying Phase 2 diagnostic schema..."
& $PsqlPath -U $user -h $hostName -p $port -d $dbName -v ON_ERROR_STOP=1 -f (Join-Path $scriptDir "schema_diagnostic_runs.sql")

Write-Host "Verifying tables..."
& $PsqlPath -U $user -h $hostName -p $port -d $dbName -c @"
SELECT table_name
FROM information_schema.tables
WHERE table_schema = 'public'
  AND table_name IN (
    'diagnostic_runs',
    'diagnostic_findings',
    'finding_affected_resources',
    'finding_evidence',
    'finding_missing_information'
  )
ORDER BY table_name;
"@

Write-Host "Phase 2 schema setup complete."
Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
