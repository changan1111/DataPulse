# PulseCheck installation guide (step by step)

Time needed: about 30 minutes the first time. You need a Windows or macOS computer that stays on, can reach the NAS and Blaze the way an editor's computer does, and a person who can edit a text file.

## Part 1 – Before you start
| Item | What to prepare |
|---|---|
| The machine | Place it where editors sit (same network area). Keep it on and logged in. |
| Python 3.10 or newer | Windows: install from python.org and tick **"Add python.exe to PATH"** (this also installs the `py` command). macOS: open Terminal and type `python3 --version`; if missing, install from python.org. |
| Internet for the first install only | The start script downloads the required Python packages once. |
| NAS | Its IP, the share name editors use, and the protocol (SMB port 445 or NFS 2049). |
| Blaze | Its web address (and port) and, if it needs a login for a health page, a username/password. |
| Contacts | Who owns NAS, Blaze (the vendor) and the internet connection, with e-mail addresses. |
| HTTPS (optional but recommended) | macOS has `openssl` already. Windows: install Git for Windows (includes it) or skip, and PulseCheck will serve plain HTTP with a warning. |

## Part 2 – Mount the NAS on this machine
- **Windows:** open File Explorer, type `\\NAS-IP\ShareName` in the address bar, sign in and tick **Remember my credentials**. The path for `.env` is exactly that: `\\10.1.10.200\Media1` (a mapped drive such as `Z:\Media1` also works).
- **macOS:** Finder > Go > Connect to Server > `smb://NAS-IP/ShareName`. It appears as `/Volumes/ShareName`. To mount it automatically after restart: System Settings > General > Login Items > add the mounted share.
- In the share, create a folder called `_pulsecheck_test`. For read-only mode (the safe default) copy one file of 8-16 MB into it and rename it `pulsecheck_readtest.bin`. **Do not** point PulseCheck at folders holding media.
- One entry is enough for one NAS, even if it has many shared folders. Pick one folder editors use.

## Part 3 – Install the server (this machine does everything)
1. Unzip `pulsecheck_complete.zip` to a folder, for example `C:\PulseCheck` or `~/PulseCheck`.
2. Run the start script once:
   - Windows: double-click `scripts\start_server.bat`
   - macOS: Terminal, `cd ~/PulseCheck` then `bash scripts/start_server.sh`
   It creates a file called `.env` and stops. That is expected.
3. Open `.env` in a text editor and change these lines (leave the rest):
   ```
   PULSECHECK_PUBLIC_URL=https://THIS-MACHINE-NAME-OR-IP:8443
   PULSECHECK_ENROLL_KEY=<long random text, 16+ characters>
   PULSECHECK_ADMIN_PASSWORD=<10+ characters with letters and digits>

   NAS_1_NAME=Main NAS
   NAS_1_HOST=10.1.10.200
   NAS_1_PORT=445
   NAS_1_PATH_WINDOWS=\\10.1.10.200\Media1
   NAS_1_PATH_MACOS=/Volumes/Media1
   NAS_1_TEST_DIR=_pulsecheck_test

   BLAZE_BASE_URL=http://10.1.10.101
   BLAZE_HEALTH_PATH=/
   BLAZE_EXPECT_STATUS=200

   TEAM_NAS=Storage team          TEAM_NAS_EMAIL=storage@yourcompany
   TEAM_BLAZE=Blaze vendor        TEAM_BLAZE_EMAIL=support@vendor
   TEAM_INTERNET=Internet provider TEAM_INTERNET_EMAIL=noc@provider
   TEAM_NETWORK=Network team      TEAM_NETWORK_EMAIL=network@yourcompany
   ```
   Put each setting on its own line. If the server will not start it tells you which secret is too weak.
4. Run the start script again. It creates the HTTPS certificate (if openssl exists), starts the server and starts its built-in probe. **Leave the window open**, or continue to Part 5.
5. Open the address from `PULSECHECK_PUBLIC_URL` in a browser. The first time, the browser warns about the certificate because it is self-signed: choose Advanced > Continue (or install `data/server.crt` as trusted).
6. Sign in as `admin` with the password you set. Go to **Settings > Change password**, then add viewer accounts under **Settings > Users**.
7. If other computers need the dashboard, allow port 8443 in the firewall when Windows/macOS asks.

## Part 4 – Check it works (first 10 minutes)
- **Workstations** lists this machine as "(central probe)" with status online.
- **Overview** fills within 1-2 minutes: gateway, internet, NAS, Blaze show a state. "not measured" for a few minutes is normal.
- NAS says **skipped: not mounted** > redo Part 2 (the share must be mounted for the user running PulseCheck). NAS says **File I/O tests did NOT run** > the test folder or `pulsecheck_readtest.bin` is missing.
- **Incidents > Send test alert** (after setting `SMTP_*` or `ALERT_WEBHOOK_URL`) confirms alerts reach the teams.
- Click **RUN FULL DIAGNOSTIC** once: you should see each step finish and a PDF available.

## Part 5 – Make it start by itself
In a terminal in the PulseCheck folder: `python scripts/autostart.py install server` (Windows: `py -3 scripts\autostart.py install server`). It starts PulseCheck every time this user logs in, so the NAS share is mounted. Restart the computer and confirm the dashboard comes back. Remove with `uninstall`.

Schedule the daily backup: run `python scripts/backup.py` from Task Scheduler (Windows) or launchd/cron (macOS).

## Part 6 – Optional: probes for other rooms or network areas
Only if a network area cannot be measured from this machine. On the server: `python scripts/make_agent_package.py --probe --name "Studio B probe"`. Copy `dist/pulsecheck-agent.zip` to a PC in that area, unzip, run `start_agent.bat` (Windows) or `./start_agent.sh` (macOS), then `install_autostart`. That PC needs Python and the NAS mounted too. It appears on the dashboard as a probe.

## Part 7 – Uninstall
`python scripts/autostart.py uninstall server`, then delete the folder. Probes: `python autostart.py uninstall agent`, then delete their folder.
