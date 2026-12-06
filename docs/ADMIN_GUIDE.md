# Admin setup guide

## 1. One-machine install (recommended)
1. Pick a machine that reaches the NAS and Blaze the way editors do, with the NAS share **mounted by the user who will run PulseCheck**.
2. Install Python 3.10+, copy the `pulsecheck` folder, run `scripts/start_server.sh` (macOS) or `scripts\start_server.bat` (Windows). The first run creates `.env` and stops.
3. Edit `.env`. Minimum: `PULSECHECK_PUBLIC_URL`, `PULSECHECK_ENROLL_KEY` (16+ characters), `PULSECHECK_ADMIN_PASSWORD` (10+ characters, letters plus digits/symbols), the NAS block, the Blaze block, the `TEAM_*` names. The server **refuses to start** with default or weak secrets.
4. Run the start script again. It creates the HTTPS certificate (needs `openssl`), starts the server and its built-in probe. Open `PULSECHECK_PUBLIC_URL`.
5. Sign in as the admin, then **Settings > Change password** and add viewer accounts under **Settings > Users**.
6. Start at login: `python scripts/autostart.py install server`.

## 2. Prepare the NAS (once per NAS)
- Mount the share on the PulseCheck machine and put the same path in `NAS_1_PATH_WINDOWS` / `NAS_1_PATH_MACOS`. All shares on one NAS need one entry; add `NAS_2_*` only for a different NAS or storage pool.
- Create the folder named in `NAS_1_TEST_DIR` inside the share. PulseCheck only touches files it creates there; it never scans or changes media.
- Read-only mode (default): put one file named `pulsecheck_readtest.bin` (8-16 MB) in that folder. Write mode (`NAS_1_READ_ONLY=false`) creates and deletes its own `pulsecheck_*.tmp` file.
- Each NAS check reads up to 64 MB (read-only) or writes `NAS_1_TEST_SIZE_MB` plus reads it back. With the one-machine install this is trivial; with many probes raise `INTERVAL_NAS`.

## 3. Blaze and other applications
Use a documented URL. `BLAZE_HEALTH_PATH=/` only proves the web server answers. If a login is required, put `BLAZE_AUTH` plus the credentials in the **same machine's** `.env` (or each probe's `agent.env`); credentials are never sent to other machines.

## 4. Daily use
- **Overview:** responsibility board (state, team, open incidents, likely culprit) and the current diagnosis with evidence, confidence and next action.
- **RUN FULL DIAGNOSTIC:** tests the selected machines now, shows progress, compares with learned normals, gives the diagnosis and a PDF. Admin only.
- **Incidents:** history with start/recovery time, evidence and notes. **Diagnostic Reports:** past one-click runs.
- Labels: *Confirmed measurement* (measured), *Likely cause* / *Possible cause* (inference), *Insufficient evidence*.

## 5. Optional probes
Needed only when a network segment cannot be measured from the server. On the server: `python scripts/make_agent_package.py --probe --name "Studio B probe"`, copy `dist/pulsecheck-agent.zip` to any PC in that segment, run `start_agent` then `install_autostart`.

## 6. Troubleshooting
| Symptom | Meaning / fix |
|---|---|
| NAS "skipped: not mounted" | The share is not mounted for the user running PulseCheck, or the path in `.env` differs. |
| NAS "File I/O tests did NOT run" | Create the test folder (and `pulsecheck_readtest.bin` in read-only mode). |
| Gateway "unverified" | It ignored ping and common ports; ICMP may be blocked. Not proof of failure. |
| Everything "learning" | Baselines need `BASELINE_MIN_SAMPLES` results per metric; fixed thresholds apply meanwhile. |
| Server will not start | The message names the weak secret to fix in `.env`. |
| Probe cannot connect | Wrong `PULSECHECK_SERVER`, firewall on port 8443, or missing `server.crt` for HTTPS. See the network guide. |
| No alerts | Incidents > **Send test alert** shows why (SMTP/webhook error). |
| Logs | `data/logs/pulsecheck.log` (server), agent log in its state folder. |
