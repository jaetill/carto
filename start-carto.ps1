# start-carto.ps1 — bring up the whole local carto stack:
#   1. Docker + Neo4j   2. the API   3. the Vite UI   4. open the browser
# API and UI each launch in their own window so they persist and you can see
# their logs. Idempotent: anything already running is left alone.

$ErrorActionPreference = 'Continue'
$repo = $PSScriptRoot
Set-Location $repo

function Test-Port($p) {
  try { (Test-NetConnection 127.0.0.1 -Port $p -WarningAction SilentlyContinue).TcpTestSucceeded } catch { $false }
}
function Test-Http($url) {
  try { (Invoke-WebRequest $url -UseBasicParsing -TimeoutSec 3).StatusCode -ge 200 } catch { $false }
}

Write-Host ''
Write-Host 'carto - starting local stack' -ForegroundColor Cyan
Write-Host "repo: $repo"
Write-Host ''

# 1) Docker engine
$dockerUp = $false
try { docker info 2>$null | Out-Null; if ($LASTEXITCODE -eq 0) { $dockerUp = $true } } catch {}
if (-not $dockerUp) {
  $dd = 'C:\Program Files\Docker\Docker\Docker Desktop.exe'
  if (Test-Path $dd) {
    Write-Host 'Starting Docker Desktop (can take a minute)...' -ForegroundColor Yellow
    Start-Process $dd
    $deadline = (Get-Date).AddSeconds(150)
    while ((Get-Date) -lt $deadline) {
      Start-Sleep 5
      try { docker info 2>$null | Out-Null; if ($LASTEXITCODE -eq 0) { $dockerUp = $true; break } } catch {}
    }
  }
  if (-not $dockerUp) { Write-Host 'Docker not available - graph features need it. Continuing.' -ForegroundColor Red }
}

# 2) Neo4j container
# Containers made by older versions were reachable from the whole network. Replace
# such a container; the graph lives in the carto-neo4j-data volume and stays.
if ($dockerUp) {
  $bindings = docker inspect carto-neo4j --format '{{json .HostConfig.PortBindings}} {{json .Mounts}}' 2>$null
  if ($bindings -and $bindings -notmatch '127\.0\.0\.1' -and $bindings -match 'carto-neo4j-data') {
    Write-Host 'Recreating Neo4j so only this PC can reach it...' -ForegroundColor Yellow
    docker stop carto-neo4j | Out-Null
    docker rm carto-neo4j | Out-Null
  }
}
if ($dockerUp -and -not (Test-Port 7687)) {
  Write-Host 'Starting Neo4j...' -ForegroundColor Yellow
  docker start carto-neo4j 2>$null | Out-Null
  if ($LASTEXITCODE -ne 0) { npm run local:neo4j 2>$null | Out-Null }
  $deadline = (Get-Date).AddSeconds(60)
  while ((Get-Date) -lt $deadline -and -not (Test-Port 7687)) { Start-Sleep 3 }
}
if (Test-Port 7687) { Write-Host 'Neo4j: up' -ForegroundColor Green }

# 3) API
if (Test-Http 'http://127.0.0.1:8787/health') {
  Write-Host 'API: already running' -ForegroundColor Green
} else {
  Write-Host 'Starting API (own window)...' -ForegroundColor Yellow
  Start-Process powershell -ArgumentList '-NoExit', '-Command', "Set-Location '$repo'; npm run local:api"
}

# 4) Vite UI
if (Test-Http 'http://localhost:5173/') {
  Write-Host 'UI: already running' -ForegroundColor Green
} else {
  Write-Host 'Starting UI (own window)...' -ForegroundColor Yellow
  Start-Process powershell -ArgumentList '-NoExit', '-Command', "Set-Location '$repo'; npm run dev"
}

# 5) Wait for the UI, then open the browser
$deadline = (Get-Date).AddSeconds(45)
while ((Get-Date) -lt $deadline -and -not (Test-Http 'http://localhost:5173/')) { Start-Sleep 2 }
Write-Host ''
if (Test-Http 'http://localhost:5173/') {
  Write-Host 'carto is up -> http://localhost:5173' -ForegroundColor Green
  Start-Process 'http://localhost:5173'
} else {
  Write-Host 'UI not responding yet - check the UI window that just opened.' -ForegroundColor Red
}
Write-Host ''
Write-Host 'This window can be closed; the API and UI run in their own windows.'
Start-Sleep 4
