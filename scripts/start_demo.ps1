$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host "Starting SENTINEL..." -ForegroundColor Cyan

$env:SENTINEL_ENV = "development"

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating Python virtual environment..." -ForegroundColor Yellow
    py -3.11 -m venv .venv
}

& ".venv\Scripts\python.exe" -m pip install -r "backend\requirements.txt"

$previousPythonPath = $env:PYTHONPATH
if ([string]::IsNullOrWhiteSpace($previousPythonPath)) {
    $env:PYTHONPATH = "$root\backend;$root"
} else {
    $env:PYTHONPATH = "$root\backend;$root;$previousPythonPath"
}
Push-Location "backend"
try {
    & "..\.venv\Scripts\python.exe" -m app.auth.seed_demo
    if ($LASTEXITCODE -ne 0) { throw "Development identity seeding failed." }
} finally {
    Pop-Location
    $env:PYTHONPATH = $previousPythonPath
}

if (-not (Test-Path "frontend\node_modules")) {
    Write-Host "Installing frontend dependencies..." -ForegroundColor Yellow
    Push-Location "frontend"
    npm install
    Pop-Location
}

$backendJob = Start-Job -ScriptBlock {
    param($Root)
    Set-Location (Join-Path $Root "backend")
    & (Join-Path $Root ".venv\Scripts\python.exe") -m uvicorn app.main:app --host 127.0.0.1 --port 8000
} -ArgumentList $root

Push-Location "frontend"
$frontendJob = Start-Job -ScriptBlock {
    param($Root)
    Set-Location (Join-Path $Root "frontend")
    npm run dev
} -ArgumentList $root
Pop-Location

Write-Host "Backend: http://127.0.0.1:8000" -ForegroundColor Green
Write-Host "Dashboard: http://127.0.0.1:5173" -ForegroundColor Green
Write-Host "Press Ctrl+C to stop, then run Stop-Job *; Remove-Job *" -ForegroundColor Yellow

try {
    while ($true) {
        Start-Sleep -Seconds 1
        Receive-Job $backendJob
        Receive-Job $frontendJob
    }
} finally {
    Stop-Job $backendJob, $frontendJob -ErrorAction SilentlyContinue
    Remove-Job $backendJob, $frontendJob -ErrorAction SilentlyContinue
}
