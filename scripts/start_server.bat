@echo off
cd /d "%~dp0.."
if not exist .env ( copy .env.example .env >nul & echo Created .env - edit it ^(addresses, keys, passwords^), then run this script again. & exit /b 0 )
if not exist .venv ( py -3 -m venv .venv && .venv\Scripts\pip install -r requirements.txt )
.venv\Scripts\python server\run.py
