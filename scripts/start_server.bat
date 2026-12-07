@echo off
cd /d "%~dp0.."
set PY=python
where py >nul 2>nul && set PY=py -3
if not exist .env (
  %PY% scripts\first_run.py || exit /b 1
  echo.
  echo Now open .env and fill in your Blaze and NAS details, see docs\STORIGEN_TEST.md, then run this script again.
  exit /b 0
)
%PY% scripts\first_run.py || exit /b 1
if not exist .venv ( %PY% -m venv .venv && .venv\Scripts\pip install -r requirements.txt )
.venv\Scripts\python server\run.py
