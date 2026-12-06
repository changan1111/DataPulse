# Newsroom PulseCheck — Stage 5 (complete)
Server (FastAPI) + agent (Python) + one dashboard. All addresses live in `.env`.

## One-machine install (default)
Install only the server. With `PULSECHECK_LOCAL_PROBE=true` (default) it tests NAS, Blaze, gateway, internet and its own resources itself, learns its own baselines, and gives the diagnosis and one-click report. The NAS share must be mounted on this machine with the paths in `.env`; Blaze credentials, if needed, go in `.env`. Results describe what this machine sees; adding agents later gives wider proof.

## Server
### First-time setup (macOS and Windows)

1. Install Python 3.10 or newer, then unzip the project folder. On Windows, make sure the Python installer adds Python to PATH.
2. Open Terminal (macOS) or PowerShell (Windows) and change directory to the project folder.
3. Run the start script once:
   - macOS: `bash scripts/start_server.sh`
   - Windows PowerShell: `.\scripts\start_server.bat`

   The first run copies `.env.example` to `.env` and exits. This is expected. It does **not** create random credentials: the copied file contains placeholders, including the default username `admin`.
4. Open `.env` in a text editor. Set `PULSECHECK_PUBLIC_URL` to an address this computer can use (and other workstations can reach if they need the dashboard). Replace these settings:
   ```env
   PULSECHECK_ADMIN_USER=admin
   PULSECHECK_ENROLL_KEY=<unique random value, at least 16 characters>
   PULSECHECK_ADMIN_PASSWORD=<unique password, at least 10 characters>
   ```
   The password must use at least two of these: letters, digits, or symbols. To generate a random value, run the matching command twice and use a different result for each secret:
   - macOS: `python3 -c 'import secrets; print(secrets.token_urlsafe(24))'`
   - Windows PowerShell: `py -3 -c "import secrets; print(secrets.token_urlsafe(24))"`

   Also set the NAS, Blaze, and application addresses you want to monitor. Keep `.env` private; do not commit it. The admin account is created on the first successful start, so save its password.
5. Run the start script again. It creates the Python environment, installs dependencies, and starts the server. Keep the terminal window open. If startup fails, read the error in that window; the server refuses default or weak secrets.
6. Open the URL you set for `PULSECHECK_PUBLIC_URL` in a browser and sign in as `PULSECHECK_ADMIN_USER` with the password from `.env`. The browser may warn about the self-signed HTTPS certificate.

To build an agent package after the server is configured, run `python scripts/make_agent_package.py`. It creates `dist/pulsecheck-agent.zip` with the server address, enrollment key, and certificate configured.

## Agent (each workstation, no admin rights needed)
Unzip `pulsecheck-agent.zip`, install Python 3.10+, run `start_agent.bat` / `./start_agent.sh`. (Autostart arrives in Stage 5.)

## Tests
`python -m unittest discover -s tests -t .` (API tests need `pip install -r requirements.txt`).

## Changing addresses
Edit `.env`, restart the server; agents pick up new targets on the next heartbeat.

## Stage 2 additions
Agent modules (`agent/diagnostics/`): `lan`, `internet`, `nas`, `apps` (Blaze + other apps), `workstation`. Each runs on its own interval from `.env` and uploads to `/api/agent/results`.
- Thresholds: `THRESH_*` in `.env`. Learned baselines come in Stage 3.
- NAS: create the folder named in `NAS_n_TEST_DIR` inside the share. Read-only mode needs a file `pulsecheck_readtest.bin` (a few MB) in it. Write mode creates and deletes only its own `pulsecheck_*.tmp` file.
- Blaze/app credentials go only in the workstation's `agent/agent.env`, never on the server.
- Install on workstations: `pip install psutil requests python-dotenv`.

## Stage 3 additions
- **Baselines:** each workstation's normal values (median of the last `BASELINE_DAYS` days, refreshed every `BASELINE_REFRESH_MIN`) are learned automatically. A result counts as degraded when its 3-sample moving average is `BASELINE_FACTOR`x worse. Until `BASELINE_MIN_SAMPLES` results exist, only the fixed thresholds apply.
- **Correlation:** Overview shows the live diagnosis (Likely cause / Possible cause / Insufficient evidence, with evidence, affected count, first detected, confidence and next action). Segments come from `CORR_SEGMENTS` or each workstation's /24.
- **One click:** RUN FULL DIAGNOSTIC (Overview or Run Diagnostic) tests the chosen workstations, shows progress per step, compares with baselines and other workstations, and offers a PDF. Admin role required. The agent only accepts the single approved job kind; no shell access exists.
- On-demand runs also include a local disk test and a traceroute.

## Stage 4 additions
- **Responsibility board (Overview):** per area (NAS, local network, internet, Blaze, other apps, workstations) the state, the responsible team (`TEAM_*` in `.env`), open incidents, incidents in 30 days and the likely culprit. A slow path *to* the NAS or Blaze is assigned to the network team; slow file operations with a fast connection go to the storage team.
- **Incidents:** opened only after the same cause persists `INCIDENT_OPEN_AFTER_CHECKS` evaluations; recovered after `INCIDENT_RECOVER_AFTER_CHECKS` clear evaluations. Each has ID, component, team, start time, detection method, affected machines, evidence, severity, status, recovery time and resolution notes (admins can add notes and acknowledge). If nothing is reporting, no incident is closed.
- **Alerts:** e-mail (SMTP) and/or Slack/Teams webhook on open, escalation to critical and recovery. Team e-mails from `TEAM_*_EMAIL` are added per incident. Failed deliveries are logged and shown on the incident. Use Incidents > Send test alert to check.
- **Optional probes:** with the default one-machine install the server probes everything itself. Only if a network segment cannot be measured from the server, build a small probe for it: `python scripts/make_agent_package.py --probe --name "Studio B probe"` and run it on any PC in that segment.
- No complaint counts are used. Only measurements feed the diagnosis.

## Stage 5 additions
Docs: `docs/ADMIN_GUIDE.md`, `NETWORK_GUIDE.md`, `SECURITY.md`, `DEPLOYMENT.md`, `CONFIGURATION.md` (every option). Autostart: `scripts/autostart.py`. Backup: `scripts/backup.py`. Demo/load test: `tools/simulator.py` (SIMULATED, separate instance only). User management, lockout, security headers and refusal to start with weak secrets are built in.

## Evidence, time lookup and samples
- Incidents > an incident > **Evidence report (PDF) for the team** and **Message to send** (for the NAS team, the Blaze vendor or the provider).
- Incidents > **What was happening at a given time?** answers "it was slow at 3:15 pm".
- `sample/PulseCheck_Sample.html` (open by double-click) and `sample/PulseCheck_Sample_Incident_Evidence.pdf` show the output using SIMULATED data. Regenerate with `python tools/make_sample.py`.
- Guides: `docs/INSTALLATION_GUIDE.md`, `docs/USER_GUIDE_LAYMAN.md`, plus the admin, network, security and deployment guides.
