# Configuration reference

Generated from `.env.example`. Edit `.env` (never commit it) and restart the server. Options starting with `#` in `.env` are optional.


## Server

| Option | Default | Meaning |
|---|---|---|
| `PULSECHECK_HOST` | `0.0.0.0` |  |
| `PULSECHECK_PORT` | `8443` |  |
| `PULSECHECK_DB_URL` | `sqlite:///./data/pulsecheck.db` |  |
| `PULSECHECK_TLS_CERT` | `./data/server.crt` | Optional TLS (HTTPS). Generate with scripts/make_cert.sh/.ps1 |
| `PULSECHECK_TLS_KEY` | `./data/server.key` |  |
| `PULSECHECK_ENROLL_KEY` | `change-me-enroll-key` | Agents must present this key once to enroll. CHANGE IT. |
| `PULSECHECK_LOCAL_PROBE` | `true` | true = this server also tests NAS/Blaze/network/internet itself (one-machine install, no agent needed) |
| `PULSECHECK_PUBLIC_URL` | `https://pulsecheck-server:8443` | Address workstations use to reach this server (used to build the agent package). Example: https://pulsecheck-server:8443 |
| `PULSECHECK_ADMIN_USER` | `admin` | First admin account (created only if no users exist). CHANGE IT. |
| `PULSECHECK_ADMIN_PASSWORD` | `change-me-now` |  |
| `PULSECHECK_SESSION_HOURS` | `12` |  |
| `PULSECHECK_RETENTION_DAYS` | `30` |  |
| `PULSECHECK_RATE_LIMIT_PER_MIN` | `120` |  |

## Central monitoring intervals (seconds), pushed to agents

| Option | Default | Meaning |
|---|---|---|
| `INTERVAL_HEARTBEAT` | `30` |  |
| `INTERVAL_LAN` | `30` |  |
| `INTERVAL_INTERNET` | `60` |  |
| `INTERVAL_NAS` | `60` |  |
| `INTERVAL_APPS` | `60` |  |
| `INTERVAL_RESOURCES` | `30` |  |
| `FAILURES_BEFORE_ALERT` | `3` | Consecutive failures before a component is called failed |
| `OFFLINE_AFTER_MISSED` | `3` | Heartbeats missed before a workstation is shown offline |

## LAN targets (Stage 2)

| Option | Default | Meaning |
|---|---|---|
| `LAN_GATEWAY` | `(empty)` | Leave blank to auto-detect each workstation's default gateway |
| `LAN_SERVERS` | `(empty)` | Comma-separated host[:port] local servers |

## Internet targets (Stage 2)

| Option | Default | Meaning |
|---|---|---|
| `INTERNET_DNS_HOSTS` | `www.google.com,www.cloudflare.com` |  |
| `INTERNET_HTTPS_URLS` | `https://www.google.com/generate_204,https://www.cloudflare.com/cdn-cgi/trace` |  |
| `INTERNET_PING_HOSTS` | `1.1.1.1,8.8.8.8` | Packet-loss check targets (ICMP; blank = skip) |

## NAS targets (Stage 2). Add NAS_2_*, NAS_3_* the same way

| Option | Default | Meaning |
|---|---|---|
| `NAS_1_NAME` | `Main NAS` |  |
| `NAS_1_HOST` | `192.168.1.50` |  |
| `NAS_1_PORT` | `445` | Port 445 = SMB, 2049 = NFS |
| `NAS_1_PATH_WINDOWS` | `\\192.168.1.50\media` | Mount path on workstations, written exactly as Windows/macOS show it (no extra backslashes). Windows: \\server\share or a drive like Z:\media   macOS: /Volumes/media |
| `NAS_1_PATH_MACOS` | `/Volumes/media` |  |
| `NAS_1_TEST_DIR` | `_pulsecheck_test` | Dedicated test folder INSIDE the share. PulseCheck only touches files it creates here. |
| `NAS_1_TEST_SIZE_MB` | `16` |  |
| `NAS_1_READ_ONLY` | `true` | true = never write, only list/stat/read |

## Blaze NRCS (Stage 2) - use documented endpoints only

| Option | Default | Meaning |
|---|---|---|
| `BLAZE_BASE_URL` | `http://blaze.local` |  |
| `BLAZE_HEALTH_PATH` | `/` |  |
| `BLAZE_EXPECT_STATUS` | `200` |  |
| `BLAZE_TIMEOUT_SECONDS` | `10` |  |
| `BLAZE_AUTH` | `none` |  |
| `BLAZE_USERNAME` | `(empty)` | BLAZE_AUTH = none / basic / bearer |
| `BLAZE_PASSWORD` | `(empty)` |  |
| `BLAZE_TOKEN` | `(empty)` |  |

## Other apps (Stage 2): APP_<n>_NAME / URL / EXPECT_STATUS

| Option | Default | Meaning |
|---|---|---|
| `APP_1_NAME` | `ClipStage` |  |
| `APP_1_URL` | `http://clipstage.local:8000/` |  |
| `APP_1_EXPECT_STATUS` | `200` |  |

## Thresholds (fixed limits for Stage 2; learned baselines arrive in Stage 3)

| Option | Default | Meaning |
|---|---|---|
| `THRESH_DNS_MS` | `300` |  |
| `THRESH_HTTP_MS` | `2000` |  |
| `THRESH_PING_MS` | `50` |  |
| `THRESH_LOSS_PCT` | `5` |  |
| `THRESH_NAS_READ_MBPS` | `50` |  |
| `THRESH_NAS_WRITE_MBPS` | `30` |  |
| `THRESH_NAS_LIST_MS` | `500` |  |
| `THRESH_NAS_STAT_MS` | `200` |  |
| `THRESH_NAS_CONNECT_MS` | `100` | Time to open a connection to the NAS port; slower than this points at the network path |
| `THRESH_APP_MS` | `3000` |  |
| `THRESH_CPU_PCT` | `90` |  |
| `THRESH_MEM_PCT` | `90` |  |
| `THRESH_DISK_FREE_GB` | `10` |  |

## Baselines & correlation (Stage 3)

| Option | Default | Meaning |
|---|---|---|
| `BASELINE_DAYS` | `3` | Normal values are learned per workstation from this many days of history (median-based) |
| `BASELINE_REFRESH_MIN` | `30` |  |
| `BASELINE_FACTOR` | `2.0` | A result is 'degraded' when its 3-sample moving average is this many times worse than baseline |
| `BASELINE_MIN_SAMPLES` | `30` | Samples needed before a baseline is trusted (until then: learning, thresholds only) |
| `CORR_MIN_DEVICES` | `3` | Correlation: workstations needed to call a problem shared, and share that must be affected |
| `CORR_MIN_FRACTION` | `0.5` |  |
| `CORR_MIN_COMPARATORS` | `2` |  |
| `CORR_SEGMENT_PREFIX` | `24` | Network segments: auto /24 from workstation IPs, or name them: "Studio A=10.1.1.0/24,Newsroom=10.1.2.0/24" |
| `CORR_SEGMENTS` | `(empty)` |  |
| `DIAG_TIMEOUT_SECONDS` | `180` | One-click diagnostic gives up on a workstation after this many seconds |

## Responsibility: which team owns each area (shown on the dashboard, in reports and alerts)

| Option | Default | Meaning |
|---|---|---|
| `TEAM_NAS` | `Storage team` |  |
| `TEAM_NAS_EMAIL` | `(empty)` |  |
| `TEAM_NETWORK` | `Network team` |  |
| `TEAM_NETWORK_EMAIL` | `(empty)` |  |
| `TEAM_INTERNET` | `Network team / ISP` |  |
| `TEAM_INTERNET_EMAIL` | `(empty)` |  |
| `TEAM_BLAZE` | `Blaze admins` |  |
| `TEAM_BLAZE_EMAIL` | `(empty)` |  |
| `TEAM_WORKSTATION` | `Desktop support` |  |
| `TEAM_WORKSTATION_EMAIL` | `(empty)` |  |
| `TEAM_APP` | `Application owner` |  |
| `TEAM_UNKNOWN` | `IT operations` |  |

## Incidents & alerts (Stage 4)

| Option | Default | Meaning |
|---|---|---|
| `INCIDENT_OPEN_AFTER_CHECKS` | `2` | Incident opens when the same cause persists for this many evaluations (1 evaluation = INCIDENT_EVAL_SECONDS) |
| `INCIDENT_RECOVER_AFTER_CHECKS` | `3` | ...and is marked recovered after it stays clear for this many evaluations |
| `INCIDENT_EVAL_SECONDS` | `30` |  |
| `INCIDENT_RETENTION_DAYS` | `365` |  |
| `ALERT_MIN_SEVERITY` | `warning` | warning = alert on every incident, critical = only critical ones |
| `ALERT_ON_RECOVERY` | `true` |  |
| `ALERT_EMAIL_TO` | `(empty)` | E-mail alerts (leave SMTP_HOST empty to disable). Team e-mails above are added per incident. |
| `SMTP_HOST` | `(empty)` |  |
| `SMTP_PORT` | `587` |  |
| `SMTP_USER` | `(empty)` |  |
| `SMTP_PASSWORD` | `(empty)` |  |
| `SMTP_FROM` | `pulsecheck@yourcompany.local` |  |
| `SMTP_STARTTLS` | `true` |  |
| `ALERT_WEBHOOK_URL` | `(empty)` | Slack / Teams incoming-webhook URL (leave empty to disable) |

## Security & operations (Stage 5)

| Option | Default | Meaning |
|---|---|---|
| `LOGIN_MAX_FAILURES` | `5` | Lock a user+client pair after this many wrong passwords, for this many seconds |
| `LOGIN_LOCK_SECONDS` | `300` |  |
| `PULSECHECK_LOG_DIR` | `./data/logs` | Log files (rotating, 5 MB x 5) |
| `PULSECHECK_ALLOW_INSECURE_DEFAULTS` | `false` | The server refuses to start with default/weak secrets. Set true ONLY for a throw-away test instance. |
| `PULSECHECK_ALLOW_SIMULATION` | `false` | Accept simulated SIM-* devices (demo/load testing). NEVER enable on the production instance. |
