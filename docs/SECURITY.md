# Security documentation

## Data collected
CPU, memory, disk use and free space, disk/network throughput, interface errors, OS version, hostname, IP, and the timings/status of the configured NAS, Blaze, gateway and internet tests. Nothing else: no documents, browsing history, passwords or user files. NAS tests touch only the configured test folder.

## Controls
- **Users:** admin and viewer roles; passwords hashed with PBKDF2-SHA256 (200k iterations); policy of 10+ characters and two character classes; sessions expire (`PULSECHECK_SESSION_HOURS`), are removed on logout and (other sessions) on password change.
- **Brute force:** per client+user lockout (`LOGIN_MAX_FAILURES`, `LOGIN_LOCK_SECONDS`), per-IP login limit, global API rate limit (`PULSECHECK_RATE_LIMIT_PER_MIN`).
- **Probes:** one-time enrollment key (constant-time compare) gives a per-device random token stored only as a SHA-256 hash on the server; revoke a device from the dashboard/API. The token file is owner-only on macOS/Linux (on Windows rely on the user profile's permissions).
- **Transport:** HTTPS with certificate verification by probes (self-signed certificate is copied into the package).
- **No remote shell:** the only server-to-agent request is the single job kind `full_diagnostic`; any other kind is refused and reported. Configuration travels as data (addresses, thresholds), never as code or commands. Host names passed to `ping`/`traceroute` are validated and executed without a shell.
- **NAS safety:** non-recursive capped listing, dedicated test folder, path-traversal rejected, deletes only its own `pulsecheck_*.tmp`, read-only mode by default.
- **Input validation and limits:** typed request models with bounds, 1 MB request cap, parameterised queries (SQLAlchemy).
- **Browser:** CSP, `X-Frame-Options: DENY`, `nosniff`, no-referrer, HSTS (HTTPS), `no-store` on API responses; all dynamic text is HTML-escaped.
- **Audit log:** logins (including failures and lockouts), user changes, enrollment, revocation, diagnostics, incident edits (Settings > Audit log).
- **Startup safety:** refuses to start with default or short secrets (override only for throw-away test instances).
- **Retention:** `PULSECHECK_RETENTION_DAYS` (measurements), `INCIDENT_RETENTION_DAYS` (incidents).
- **Simulation isolation:** `SIM-*` devices are rejected unless `PULSECHECK_ALLOW_SIMULATION=true`; the dashboard shows a banner on such instances.

## Known limitations (be aware)
- Secrets (`.env`, Blaze/SMTP credentials, `agent.env`) are plain text files: restrict file permissions to the service account.
- The database file is not encrypted; protect the folder and backups.
- The CSP allows inline scripts because the dashboard is a single page; mitigated by escaping all dynamic output.
- No multi-factor authentication or SSO. Rate limiter, lockout and pending-incident counters are in memory (single server process; reset on restart).
- Self-signed certificates must be distributed to probes; use your own CA certificate by setting `PULSECHECK_TLS_CERT/KEY` if you have one.
- The server has not been penetration tested.

## Hardening checklist
Strong unique enroll key and admin password; HTTPS only; firewall port 8443 to the newsroom network; viewer accounts for non-admins; service account with minimal rights (no administrator); NAS test folder writable only by that account; daily `scripts/backup.py`; review the audit log.
