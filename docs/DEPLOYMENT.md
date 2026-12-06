# Production deployment guide

## Sizing
One-machine install: any modern workstation/small server. SQLite is fine for the one-machine install and a few dozen probes. Run **one server process** (the default).

## Install and start at login
1. Follow the admin guide (`.env`, first run, HTTPS).
2. `python scripts/autostart.py install server` (macOS LaunchAgent with restart; Windows scheduled task at logon). It runs at **login on purpose** so the user's NAS mount exists. Windows tasks do not restart on crash; check `data/logs/`. Remove with `uninstall`. Use `--print` to see what would be installed.
3. Probes: unzip the package, `install_autostart.bat` / `./install_autostart.sh`.

## Backup and restore
- `python scripts/backup.py --keep 14` writes a consistent copy to `data/backups/` (safe while running). Schedule it daily. Also keep a copy of `.env` and `data/server.crt|key` somewhere safe.
- Restore: stop the server, copy a backup over `data/pulsecheck.db`, start.

## Upgrade
Stop the server, run a backup, replace the program files (keep `.env` and `data/`), start. New columns are added automatically at startup.

## Logs
`data/logs/pulsecheck.log` (rotating 5 MB x 5), stdout, and `data/logs/server-autostart.log` when autostarted.

## PostgreSQL (migration path, not tested here)
Install `psycopg2-binary`, create a database, set `PULSECHECK_DB_URL=postgresql+psycopg2://user:pass@host/pulsecheck`, start (tables are created). No data-migration tool is included; start fresh or use `pgloader`.

## Demo and load testing (SIMULATED data, separate instance only)
```
PULSECHECK_ALLOW_SIMULATION=true PULSECHECK_ENROLL_KEY=demo-enroll-key-123456 PULSECHECK_ADMIN_PASSWORD=Demo-pass-2026 \
PULSECHECK_DB_URL=sqlite:///./data/demo.db PULSECHECK_PORT=8450 PULSECHECK_TLS_CERT= PULSECHECK_TLS_KEY= \
PULSECHECK_LOCAL_PROBE=false INCIDENT_EVAL_SECONDS=5 python server/run.py
python tools/simulator.py --url http://127.0.0.1:8450 --key demo-enroll-key-123456 --scenario nas_slowdown --devices 20
```
Scenarios: `healthy`, `nas_slowdown`, `blaze_slowdown`, `internet_outage`, `single_workstation`, `segment_issue`, `recovery`. Watch Overview and Incidents. For load testing use `--scenario healthy --devices 100 --cycles 20 --interval 1`; it prints request latency percentiles and exits non-zero on errors. Never point the simulator at the production instance (it will refuse `SIM-*` anyway).

## Not included
A compiled `.exe`/`.pkg` installer (build one with PyInstaller if required); Linux service files; Docker image.

## Production checklist
- [ ] `.env` secrets changed, HTTPS certificate in place
- [ ] NAS test folder and read test file created, share mounted for the service user
- [ ] Autostart installed and verified after a reboot
- [ ] Daily backup scheduled; restore tried once
- [ ] Alert test delivered (Incidents > Send test alert)
- [ ] `TEAM_*` names and e-mails set
- [ ] Viewer accounts created; default admin password changed
- [ ] Probes only where a segment cannot be measured centrally
