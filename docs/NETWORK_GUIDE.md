# Network configuration guide

## Connections
| From | To | Port | Purpose |
|---|---|---|---|
| Browsers, probes | PulseCheck server | TCP 8443 (`PULSECHECK_PORT`) | dashboard, API (HTTPS) |
| PulseCheck machine / probes | NAS | TCP 445 (SMB) or 2049 (NFS) and the mounted share | NAS tests |
| PulseCheck machine / probes | Blaze | the port in `BLAZE_BASE_URL` | health check |
| PulseCheck machine / probes | DNS server, internet hosts | UDP/TCP 53, TCP 443 | internet tests |
| PulseCheck machine / probes | gateway, internet hosts | ICMP echo (optional) | latency and packet loss |
| Server | SMTP / webhook | per `SMTP_PORT`, 443 | alerts |

Nothing connects **to** a workstation or probe. Probes only open outbound connections to the server.

## Rules of thumb
- **ICMP blocked:** gateway/server ping failures show as *unverified*, never *down*. Add `host:port` to `LAN_SERVERS` for a TCP check.
- **Internet tests:** replace `INTERNET_DNS_HOSTS` / `INTERNET_HTTPS_URLS` with hosts your firewall allows. The HTTP probe does not use a proxy; if internet access is only via proxy these tests will fail.
- **Certificates:** the server makes a self-signed certificate for the host in `PULSECHECK_PUBLIC_URL`. The agent package copies `server.crt` and uses it, so connections are verified. If you change the server name, delete `data/server.*` and restart, then rebuild the package.
- **Segments:** workstations are grouped by /24 of their IP, or name them with `CORR_SEGMENTS="Studio A=10.1.1.0/24,Newsroom=10.1.2.0/24"`. A problem confined to one segment is reported as that segment's network path.
- **Load on the NAS:** each NAS check moves up to 64 MB (read-only) or `NAS_*_TEST_SIZE_MB` x 2 (write mode). With N probes at 60 s that is roughly N x 1 MB/s; raise `INTERVAL_NAS` when running many probes.
- **Time:** timestamps are taken by the server on receipt; keep the server clock correct (NTP).
- **IPv6:** targets work by name; segment grouping falls back to "unknown" for IPv6 addresses.
