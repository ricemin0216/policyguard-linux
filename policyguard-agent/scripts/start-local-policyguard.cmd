@echo off
setlocal
rem Start the existing PolicyGuard system on 127.0.0.1:27080 without modifying it.
rem Data is kept under policyguard-agent\.pg_local_data (ignored by git).

set "HERE=%~dp0"
set "ROOT=%HERE%.."
set "PG_ROOT=%ROOT%\..\monitor"
set "POLICY_GUARD_DATA_DIR=%ROOT%\.pg_local_data"

if not exist "%PG_ROOT%\.venv\Scripts\python.exe" (
  echo [ERROR] PolicyGuard venv not found: %PG_ROOT%\.venv\Scripts\python.exe
  exit /b 1
)

cd /d "%PG_ROOT%"
echo PolicyGuard local: http://127.0.0.1:27080
echo Data dir: %POLICY_GUARD_DATA_DIR%
echo Press Ctrl+C to stop.
".venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 27080 --log-level warning
