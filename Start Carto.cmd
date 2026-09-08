@echo off
REM Double-click this to start the whole carto stack (Docker/Neo4j, API, UI).
powershell -ExecutionPolicy Bypass -NoProfile -File "%~dp0start-carto.ps1"
