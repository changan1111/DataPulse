"""All configuration comes from environment / .env. Nothing is hardcoded."""
import os, re
from pathlib import Path
from dotenv import load_dotenv
from .incidents import AREAS, DEFAULT_TEAMS
from .security import check_password

ROOT = Path(__file__).resolve().parents[2]
load_dotenv(os.environ.get("PULSECHECK_ENV", ROOT / ".env"))

def _i(k, d): 
    try: return int(os.environ.get(k, d))
    except ValueError: return int(d)
def _s(k, d=""): return os.environ.get(k, d).strip()
def _list(k): return [x.strip() for x in _s(k).split(",") if x.strip()]

class Settings:
    def load(self):
        self.host = _s("PULSECHECK_HOST", "0.0.0.0")
        self.port = _i("PULSECHECK_PORT", 8443)
        self.db_url = _s("PULSECHECK_DB_URL", "sqlite:///./data/pulsecheck.db")
        self.tls_cert, self.tls_key = _s("PULSECHECK_TLS_CERT"), _s("PULSECHECK_TLS_KEY")
        self.enroll_key = _s("PULSECHECK_ENROLL_KEY", "change-me-enroll-key")
        self.admin_user = _s("PULSECHECK_ADMIN_USER", "admin")
        self.admin_password = _s("PULSECHECK_ADMIN_PASSWORD", "change-me-now")
        self.session_hours = _i("PULSECHECK_SESSION_HOURS", 12)
        self.retention_days = _i("PULSECHECK_RETENTION_DAYS", 30)
        self.rate_limit = _i("PULSECHECK_RATE_LIMIT_PER_MIN", 120)
        self.intervals = {k: _i("INTERVAL_" + k.upper(), d) for k, d in
            dict(heartbeat=30, lan=30, internet=60, nas=60, apps=60, resources=30, blazeapi=10).items()}
        self.storigen_settle = _i("STORIGEN_SETTLE_SECONDS", 120); self.storigen_min_samples = _i("STORIGEN_MIN_SAMPLES", 30)
        self.failures_before_alert = _i("FAILURES_BEFORE_ALERT", 3)
        self.offline_after_missed = _i("OFFLINE_AFTER_MISSED", 3)
        self.allow_insecure = _s("PULSECHECK_ALLOW_INSECURE_DEFAULTS", "false").lower() == "true"
        self.allow_simulation = _s("PULSECHECK_ALLOW_SIMULATION", "false").lower() == "true"
        self.login_max_failures = _i("LOGIN_MAX_FAILURES", 5); self.login_lock_seconds = _i("LOGIN_LOCK_SECONDS", 300)
        self.log_dir = _s("PULSECHECK_LOG_DIR", "./data/logs")
        self.public_url = _s("PULSECHECK_PUBLIC_URL")
        self.baseline_days = _i("BASELINE_DAYS", 3); self.baseline_refresh_min = _i("BASELINE_REFRESH_MIN", 30)
        self.baseline_factor = float(os.environ.get("BASELINE_FACTOR", "2.0")); self.baseline_min_samples = _i("BASELINE_MIN_SAMPLES", 30)
        self.corr_min_devices = _i("CORR_MIN_DEVICES", 3); self.corr_min_fraction = float(os.environ.get("CORR_MIN_FRACTION", "0.5"))
        self.corr_min_comparators = _i("CORR_MIN_COMPARATORS", 2); self.corr_prefix = _i("CORR_SEGMENT_PREFIX", 24)
        self.corr_segments = _s("CORR_SEGMENTS"); self.diag_timeout = _i("DIAG_TIMEOUT_SECONDS", 180)
        self.incident_open_after = _i("INCIDENT_OPEN_AFTER_CHECKS", 2); self.incident_recover_after = _i("INCIDENT_RECOVER_AFTER_CHECKS", 3)
        self.incident_eval_seconds = _i("INCIDENT_EVAL_SECONDS", 30); self.incident_retention_days = _i("INCIDENT_RETENTION_DAYS", 365)
        self.teams = {a: dict(name=_s(f"TEAM_{a.upper()}") or DEFAULT_TEAMS[a], email=_s(f"TEAM_{a.upper()}_EMAIL")) for a in AREAS}
        self.alerts = dict(min_severity=_s("ALERT_MIN_SEVERITY", "warning").lower() if _s("ALERT_MIN_SEVERITY", "warning").lower() in ("warning", "critical") else "warning",
            on_recovery=_s("ALERT_ON_RECOVERY", "true").lower() != "false", email_to=_list("ALERT_EMAIL_TO"), webhook=_s("ALERT_WEBHOOK_URL"),
            smtp_host=_s("SMTP_HOST"), smtp_port=_i("SMTP_PORT", 587), smtp_user=_s("SMTP_USER"), smtp_password=os.environ.get("SMTP_PASSWORD", ""),
            sender=_s("SMTP_FROM", "pulsecheck@localhost"), starttls=_s("SMTP_STARTTLS", "true").lower() != "false")
        return self

    def fatal_errors(self, need_admin_password=False):
        """Startup refuses weak secrets unless PULSECHECK_ALLOW_INSECURE_DEFAULTS=true."""
        e = []
        if self.enroll_key == "change-me-enroll-key" or len(self.enroll_key) < 16: e.append("PULSECHECK_ENROLL_KEY must be changed and at least 16 characters")
        if need_admin_password:
            m = check_password(self.admin_password, self.admin_user)
            if self.admin_password == "change-me-now" or m: e.append("PULSECHECK_ADMIN_PASSWORD is not acceptable: " + (m or "still the default"))
        return e

    def insecure_defaults(self):
        w = []
        if self.enroll_key == "change-me-enroll-key": w.append("PULSECHECK_ENROLL_KEY is the default")
        if self.admin_password == "change-me-now": w.append("PULSECHECK_ADMIN_PASSWORD is the default")
        return w

    def targets(self):
        """Targets pushed to agents. Credentials for NAS/Blaze are NEVER included here."""
        nas = []
        for n in sorted({int(m.group(1)) for k in os.environ if (m := re.match(r"NAS_(\d+)_HOST$", k))}):
            p = f"NAS_{n}_"
            nas.append(dict(id=n, name=_s(p+"NAME", f"NAS {n}"), host=_s(p+"HOST"), port=_i(p+"PORT", 445),
                path_windows=_s(p+"PATH_WINDOWS"), path_macos=_s(p+"PATH_MACOS"),
                test_dir=_s(p+"TEST_DIR", "_pulsecheck_test"), test_size_mb=min(_i(p+"TEST_SIZE_MB", 16), 256),
                read_only=_s(p+"READ_ONLY", "true").lower() != "false"))
        apps = []
        for n in sorted({int(m.group(1)) for k in os.environ if (m := re.match(r"APP_(\d+)_URL$", k))}):
            p = f"APP_{n}_"
            apps.append(dict(id=n, name=_s(p+"NAME", f"App {n}"), url=_s(p+"URL"), expect_status=_i(p+"EXPECT_STATUS", 200)))
        blaze = None
        if _s("BLAZE_BASE_URL"):
            blaze = dict(base_url=_s("BLAZE_BASE_URL"), health_path=_s("BLAZE_HEALTH_PATH", "/"),
                expect_status=_i("BLAZE_EXPECT_STATUS", 200), timeout=_i("BLAZE_TIMEOUT_SECONDS", 10),
                auth=_s("BLAZE_AUTH", "none"))
        blazeapi = None
        if _s("BLAZE_BASE_URL") and _s("BLAZE_API_ENABLED", "false").lower() == "true":
            paths = []
            for part in _s("BLAZE_API_PATHS", "session|/DataService/sessions/{sid}").split(";"):
                label, _, path = part.strip().partition("|")
                label, path = label.strip()[:40], path.strip()
                if label and re.fullmatch(r"/DataService/[A-Za-z0-9_\-./{}%?=&,:+~]*", path): paths.append(dict(label=label, path=path))   # no spaces / control characters: it is written into a request line
            blazeapi = dict(paths=paths[:6], timeout=min(max(_i("BLAZE_API_TIMEOUT_SECONDS", 15), 3), 60))
        thr = dict(dns_ms=_i("THRESH_DNS_MS", 300), http_ms=_i("THRESH_HTTP_MS", 2000), ping_ms=_i("THRESH_PING_MS", 50),
            loss_pct=_i("THRESH_LOSS_PCT", 5), nas_read_mbps=_i("THRESH_NAS_READ_MBPS", 50), nas_write_mbps=_i("THRESH_NAS_WRITE_MBPS", 30),
            nas_list_ms=_i("THRESH_NAS_LIST_MS", 500), nas_stat_ms=_i("THRESH_NAS_STAT_MS", 200), app_ms=_i("THRESH_APP_MS", 3000),
            nas_connect_ms=_i("THRESH_NAS_CONNECT_MS", 100), blaze_api_ms=_i("THRESH_BLAZE_API_MS", 1500), cpu_pct=_i("THRESH_CPU_PCT", 90), mem_pct=_i("THRESH_MEM_PCT", 90), disk_free_gb=_i("THRESH_DISK_FREE_GB", 10))
        return dict(lan=dict(gateway=_s("LAN_GATEWAY") or None, servers=_list("LAN_SERVERS")),
            internet=dict(dns_hosts=_list("INTERNET_DNS_HOSTS"), https_urls=_list("INTERNET_HTTPS_URLS"), ping_hosts=_list("INTERNET_PING_HOSTS")),
            nas=nas, blaze=blaze, blazeapi=blazeapi, apps=apps, thresholds=thr)

settings = Settings().load()
