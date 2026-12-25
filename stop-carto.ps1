# stop-carto.ps1 — stop the carto API and UI (leaves the Neo4j container running;
# use `docker stop carto-neo4j` if you want that down too).

$stopped = 0
Get-CimInstance Win32_Process -Filter "Name='node.exe'" |
  Where-Object {
    $_.CommandLine -match 'lambda[\\/]local[\\/]server\.mjs' -or
    ($_.CommandLine -match 'vite[\\/]bin' -and $_.CommandLine -match [regex]::Escape($PSScriptRoot))
  } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; $stopped++ }

Write-Host "Stopped $stopped carto process(es) (API + UI)." -ForegroundColor Green
Write-Host "Neo4j container left running. 'docker stop carto-neo4j' to stop it."
Start-Sleep 3
