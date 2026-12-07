"""Newsroom PulseCheck server - Stage 1: auth, agent enrollment, heartbeat, workstation dashboard API."""
import json, logging, threading, time, uuid
from collections import defaultdict
from statistics import median
from typing import Literal
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi import FastAPI, Depends, HTTPException, Header, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import select, func, delete
from sqlalchemy.orm import Session as DB
from .config import settings
from .db import Base, engine, get_db, SessionLocal
from .models import User, Session, Device, Heartbeat, AuditLog, Measurement, Baseline, DiagnosticRun, DiagnosticJob, Incident, AlertLog, StorigenMark, now
from .states import device_state, aggregate, medians
from .baseline import TRACKED, make_baseline, deviations
from .snapshot import Row, build_devices, series_state
from .correlate import correlate, summarize, parse_segments
from .reports import build_pdf, build_incident_pdf
from .incidents import area_of, fingerprint, evaluate, detection_method, RANK as SEV
from .alerts import dispatch
from . import evidence as ev_mod
from .moment import components_at
from .storigen import build_report, render_fragment, render_html, state_at, PROBE_MODULES
from .security import hash_password, verify_password, new_token, token_hash, safe_eq, RateLimiter, LoginGuard, check_password

log = logging.getLogger("pulsecheck")
limiter = RateLimiter(settings.rate_limit)
auth_limiter = RateLimiter(20)
guard = LoginGuard(settings.login_max_failures, settings.login_lock_seconds)
STATIC = Path(__file__).parent / "static"
app = FastAPI(title="Newsroom PulseCheck", version="0.1.0")

def audit(db, actor, action, detail=""):
    db.add(AuditLog(actor=actor, action=action, detail=detail[:2000])); db.commit()

@app.on_event("startup")
def startup():
    import logging.handlers, os
    os.makedirs(settings.log_dir, exist_ok=True); os.makedirs("data", exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s", force=True, handlers=[
        logging.StreamHandler(), logging.handlers.RotatingFileHandler(os.path.join(settings.log_dir, "pulsecheck.log"), maxBytes=5_000_000, backupCount=5)])
    Base.metadata.create_all(engine); migrate(); load_baselines()
    threading.Thread(target=_baseline_loop, daemon=True).start(); threading.Thread(target=_incident_loop, daemon=True).start()
    for w in settings.insecure_defaults(): log.warning("SECURITY: %s - change it in .env", w)
    with SessionLocal() as db:
        first = not db.scalar(select(func.count(User.id)))
        errs = settings.fatal_errors(need_admin_password=first)
        if errs and not settings.allow_insecure: raise RuntimeError("Refusing to start: " + "; ".join(errs) + ". Fix .env (or set PULSECHECK_ALLOW_INSECURE_DEFAULTS=true for a throw-away test instance).")
        db.execute(delete(Session).where(Session.expires_at < now())); db.commit()
        if first:
            db.add(User(username=settings.admin_user, password_hash=hash_password(settings.admin_password), role="admin"))
            db.commit(); log.info("Created initial admin user '%s'", settings.admin_user)
        cutoff = now() - timedelta(days=settings.retention_days)
        db.execute(delete(Heartbeat).where(Heartbeat.ts < cutoff)); db.execute(delete(Measurement).where(Measurement.ts < cutoff)); db.execute(delete(Incident).where(Incident.status == "recovered", Incident.recovered_at < now() - timedelta(days=settings.incident_retention_days))); db.commit()

@app.middleware("http")
async def hardening(request: Request, call_next):
    if int(request.headers.get("content-length") or 0) > 1_000_000: return JSONResponse({"detail": "Request too large"}, status_code=413)
    r = await call_next(request)
    r.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"})
    if request.url.scheme == "https": r.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.url.path.startswith("/api"): r.headers["Cache-Control"] = "no-store"
    return r

@app.middleware("http")
async def rate_limit(request: Request, call_next):
    if request.url.path.startswith("/api") and not limiter.allow(request.client.host if request.client else "?"):
        return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429)
    return await call_next(request)

# ---------- auth (dashboard users) ----------
class Login(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)

@app.post("/api/auth/login")
def login(body: Login, request: Request, db: DB = Depends(get_db)):
    ip = request.client.host if request.client else "?"; key = f"{ip}|{body.username.lower()}"
    if not auth_limiter.allow(ip): raise HTTPException(429, "Too many login attempts")
    left = guard.locked(key)
    if left: audit(db, body.username, "login_blocked", ip); raise HTTPException(429, f"Account temporarily locked. Try again in {left} s.")
    u = db.scalar(select(User).where(User.username == body.username))
    if not u or not verify_password(body.password, u.password_hash):
        guard.fail(key); audit(db, body.username, "login_failed", ip); raise HTTPException(401, "Invalid credentials")
    guard.ok(key)
    tok = new_token()
    db.add(Session(token_hash=token_hash(tok), user_id=u.id, expires_at=now() + timedelta(hours=settings.session_hours)))
    db.commit(); audit(db, u.username, "login")
    return {"token": tok, "role": u.role, "username": u.username}

def current_user(authorization: str = Header(default=""), db: DB = Depends(get_db)) -> User:
    if not authorization.startswith("Bearer "): raise HTTPException(401, "Not authenticated")
    s = db.get(Session, token_hash(authorization[7:]))
    exp = s.expires_at.replace(tzinfo=s.expires_at.tzinfo or now().tzinfo) if s else None
    if not s or exp < now(): raise HTTPException(401, "Session expired")
    return db.get(User, s.user_id)

def require_admin(u: User = Depends(current_user)) -> User:
    if u.role != "admin": raise HTTPException(403, "Admin role required")
    return u

# ---------- agent API ----------
class Enroll(BaseModel):
    device_id: str = Field(min_length=36, max_length=36)
    name: str = Field(min_length=1, max_length=128)
    os: str = Field(default="", max_length=128)
    ip: str = Field(default="", max_length=64)
    agent_version: str = Field(default="", max_length=32)
    role: Literal["workstation", "probe", "central"] = "workstation"
    enroll_key: str

@app.post("/api/agent/register")
def register(b: Enroll, db: DB = Depends(get_db)):
    if b.name.upper().startswith("SIM-") and not settings.allow_simulation: raise HTTPException(403, "Simulated devices are not accepted by this instance")
    if not safe_eq(b.enroll_key, settings.enroll_key):
        audit(db, b.name, "enroll_rejected", f"device={b.device_id}"); raise HTTPException(403, "Bad enrollment key")
    try: uuid.UUID(b.device_id)
    except ValueError: raise HTTPException(422, "device_id must be a UUID")
    tok, d = new_token(), db.get(Device, b.device_id)
    if d and d.revoked: raise HTTPException(403, "Device revoked")
    if not d: d = Device(id=b.device_id, token_hash="", name=b.name); db.add(d)
    d.token_hash, d.name, d.os, d.ip, d.agent_version, d.role = token_hash(tok), b.name, b.os, b.ip, b.agent_version, b.role
    db.commit(); audit(db, b.name, "device_enrolled", b.device_id)
    return {"token": tok, "config": agent_config()}

def agent_config():
    return {"intervals": settings.intervals, "failures_before_alert": settings.failures_before_alert,
            "targets": settings.targets()}

def current_device(x_device_id: str = Header(default=""), x_device_token: str = Header(default=""),
                   db: DB = Depends(get_db)) -> Device:
    d = db.get(Device, x_device_id)
    if not d or d.revoked or not safe_eq(token_hash(x_device_token), d.token_hash):
        raise HTTPException(401, "Invalid device credentials")
    return d

class Metrics(BaseModel):
    cpu: float | None = Field(default=None, ge=0, le=100)
    mem: float | None = Field(default=None, ge=0, le=100)
    disk_used: float | None = Field(default=None, ge=0, le=100)
    disk_free_gb: float | None = Field(default=None, ge=0)
    net_errors: int | None = Field(default=None, ge=0)
    net_drops: int | None = Field(default=None, ge=0)

class Beat(BaseModel):
    name: str = Field(max_length=128); os: str = Field(default="", max_length=128)
    ip: str = Field(default="", max_length=64); agent_version: str = Field(default="", max_length=32)
    role: Literal["workstation", "probe", "central"] = "workstation"
    metrics: Metrics = Metrics()

@app.post("/api/agent/heartbeat")
def heartbeat(b: Beat, d: Device = Depends(current_device), db: DB = Depends(get_db)):
    d.name, d.os, d.ip, d.agent_version, d.role, d.last_seen = b.name, b.os, b.ip, b.agent_version, b.role, now()
    db.add(Heartbeat(device_id=d.id, **b.metrics.model_dump())); db.commit()
    return {"ok": True, "config": agent_config()}

# ---------- dashboard API ----------
def device_status(d: Device) -> str:
    if d.revoked: return "revoked"
    if not d.last_seen: return "never_seen"
    ls = d.last_seen if d.last_seen.tzinfo else d.last_seen.replace(tzinfo=now().tzinfo)
    limit = settings.intervals["heartbeat"] * settings.offline_after_missed
    return "online" if (now() - ls).total_seconds() <= limit else "offline"

RANK = {"failed": 5, "degraded": 4, "suspect": 3, "ok": 2, "unverified": 1, "skipped": 1, "unknown": 0}
VALUE = {"nas": ("read_mbps", "MB/s"), "internet": ("https_total_ms", "ms"), "blaze": ("total_ms", "ms")}

def aware(dt): return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

def migrate():
    """Add columns introduced after the first release (create_all only creates missing tables)."""
    from sqlalchemy import inspect, text
    insp = inspect(engine)
    if "measurements" in insp.get_table_names() and "run_id" not in {c["name"] for c in insp.get_columns("measurements")}:
        with engine.begin() as cx: cx.execute(text("ALTER TABLE measurements ADD COLUMN run_id INTEGER"))
    if "devices" in insp.get_table_names() and "role" not in {c["name"] for c in insp.get_columns("devices")}:
        with engine.begin() as cx: cx.execute(text("ALTER TABLE devices ADD COLUMN role VARCHAR(12) DEFAULT 'workstation'"))

_BASE = {}  # (device, module, target) -> {metric: {median, p90, n}}

def load_baselines():
    global _BASE
    with SessionLocal() as db:
        d = {}
        for b in db.scalars(select(Baseline)): d.setdefault((b.device_id, b.module, b.target), {})[b.key] = {"median": b.median, "p90": b.p90, "n": b.n}
    _BASE = d

def refresh_baselines():
    """Median of the last BASELINE_DAYS days (excluding the newest 15 min), per workstation/target/metric."""
    with SessionLocal() as db:
        lo, hi = now() - timedelta(days=settings.baseline_days), now() - timedelta(minutes=15)
        for did, mod, tg in db.execute(select(Measurement.device_id, Measurement.module, Measurement.target).where(Measurement.ts >= lo).distinct()).all():
            if mod == "workstation": continue
            vals = defaultdict(list)
            for m in db.scalars(select(Measurement.metrics).where(Measurement.device_id == did, Measurement.module == mod, Measurement.target == tg,
                    Measurement.ts >= lo, Measurement.ts <= hi, Measurement.status.in_(("ok", "degraded"))).order_by(Measurement.ts.desc()).limit(3000)):
                for k, v in json.loads(m).items():
                    if k in TRACKED: vals[k].append(v)
            db.execute(delete(Baseline).where(Baseline.device_id == did, Baseline.module == mod, Baseline.target == tg))
            for k, v in vals.items():
                bl = make_baseline(v)
                if bl: db.add(Baseline(device_id=did, module=mod, target=tg, key=k, median=bl["median"], p90=bl["p90"], n=bl["n"]))
        db.commit()
    load_baselines()

def _baseline_loop():
    time.sleep(30)
    while True:
        try: refresh_baselines()
        except Exception: log.exception("baseline refresh failed")
        time.sleep(settings.baseline_refresh_min * 60)

def state_cfg(): return dict(n=settings.failures_before_alert, w=3, factor=settings.baseline_factor, min_samples=settings.baseline_min_samples, scan=40)
def corr_cfg(): return dict(min_devices=settings.corr_min_devices, min_fraction=settings.corr_min_fraction, min_comparators=settings.corr_min_comparators,
                            prefix=settings.corr_prefix, segments=parse_segments(settings.corr_segments))

class Recent(dict):
    ts = 0.0; info = None

_RC = {}
def recent(db: DB, minutes=30, fresh=False):
    """Newest-first measurement rows per (device, module, target); cached 10 s."""
    c = _RC.get(minutes)
    if c and not fresh and time.time() - c.ts < 10: return c
    rows = db.scalars(select(Measurement).where(Measurement.ts >= now() - timedelta(minutes=minutes))
                      .order_by(Measurement.ts.desc()).limit(200000)).all()
    by = Recent()
    for r in rows: by.setdefault((r.device_id, r.module, r.target), []).append(r)
    by.ts = time.time(); _RC[minutes] = by; return by

def _row(r):
    if not hasattr(r, "_row"):
        r._row = Row(aware(r.ts).isoformat(), r.status, json.loads(r.metrics), json.loads(r.notes), r.error)
    return r._row

def series_info(by):
    """State of every (device, module, target) series, baseline-aware and requiring consecutive results."""
    if by.info is None:
        by.info = {k: series_state([_row(r) for r in rows[:40]], _BASE.get(k), state_cfg()) for k, rows in by.items()}
    return by.info

def _states(by, module, target=None, only=None):
    st, met = {}, {}
    for (did, mod, tg), info in series_info(by).items():
        if mod != module or (target and tg != target) or (only and did != only): continue
        if did not in st or RANK[info["state"]] > RANK[st[did]]: st[did], met[did] = info["state"], info["metrics"]
    return st, met

def summary(by, module, target=None):
    st, met = _states(by, module, target)
    return {**aggregate(st), "metrics": medians(list(met.values()))}

def dev_component(by, did, module, target=None, key=None):
    st, met = _states(by, module, target, only=did)
    if did not in st: return None
    k, unit = VALUE.get(key or module, (None, ""))
    return {"state": st[did], "value": met[did].get(k) if k else None, "unit": unit}

def device_row(d: Device, db: DB, by=None):
    by = by if by is not None else recent(db)
    hb = db.scalar(select(Heartbeat).where(Heartbeat.device_id == d.id).order_by(Heartbeat.ts.desc()).limit(1))
    m = {k: getattr(hb, k) for k in ("cpu", "mem", "disk_used", "disk_free_gb")} if hb else {}
    return {"id": d.id, "name": d.name, "role": d.role, "os": d.os, "ip": d.ip, "agent_version": d.agent_version,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None, "status": device_status(d),
            "cpu": m.get("cpu"), "mem": m.get("mem"), "disk_used": m.get("disk_used"),
            "disk_free_gb": m.get("disk_free_gb"), "nas": dev_component(by, d.id, "nas"),
            "internet": dev_component(by, d.id, "internet", "internet"), "blaze": dev_component(by, d.id, "blaze")}

@app.get("/api/workstations")
def workstations(q: str = "", status: str = "", _: User = Depends(current_user), db: DB = Depends(get_db)):
    by = recent(db); rows = [device_row(d, db, by) for d in db.scalars(select(Device).order_by(Device.name))]
    if q: rows = [r for r in rows if q.lower() in (r["name"] + r["ip"] + r["os"]).lower()]
    if status: rows = [r for r in rows if r["status"] == status]
    return rows

@app.get("/api/workstations/{device_id}/history")
def history(device_id: str, limit: int = 120, _: User = Depends(current_user), db: DB = Depends(get_db)):
    hb = db.scalars(select(Heartbeat).where(Heartbeat.device_id == device_id)
                    .order_by(Heartbeat.ts.desc()).limit(min(limit, 1000))).all()[::-1]
    return [{"ts": h.ts.isoformat(), "cpu": h.cpu, "mem": h.mem, "disk_used": h.disk_used} for h in hb]

@app.delete("/api/workstations/{device_id}")
def revoke(device_id: str, u: User = Depends(require_admin), db: DB = Depends(get_db)):
    d = db.get(Device, device_id)
    if not d: raise HTTPException(404, "Unknown device")
    d.revoked = True; db.commit(); audit(db, u.username, "device_revoked", device_id)
    return {"ok": True}

@app.get("/api/overview")
def overview(_: User = Depends(current_user), db: DB = Depends(get_db)):
    st = [device_status(d) for d in db.scalars(select(Device).where(Device.revoked == False))]  # noqa: E712
    by = recent(db)
    comp = {"nas": summary(by, "nas"), "network": summary(by, "lan", "gateway"),
            "internet": summary(by, "internet", "internet"), "blaze": summary(by, "blaze")}
    return {"workstations": {"total": len(st), "online": st.count("online"), "offline": st.count("offline")},
            "components": comp, "active_incidents": None, "stage": 5, "simulation_allowed": settings.allow_simulation}

@app.get("/api/infrastructure")
def infrastructure(_: User = Depends(current_user), db: DB = Depends(get_db)):
    by, keys = recent(db), sorted({(m, t) for (_, m, t) in recent(db)})
    return [{"module": m, "target": t, **summary(by, m, t)} for m, t in keys if m != "workstation"]

@app.get("/api/series")
def series(module: str, target: str, key: str, minutes: int = 60, device_id: str = "",
           _: User = Depends(current_user), db: DB = Depends(get_db)):
    q = select(Measurement).where(Measurement.module == module, Measurement.target == target,
                                  Measurement.ts >= now() - timedelta(minutes=min(max(minutes, 1), 1440)))
    if device_id: q = q.where(Measurement.device_id == device_id)
    buckets = {}
    for r in db.scalars(q.order_by(Measurement.ts).limit(50000)):
        v = json.loads(r.metrics).get(key)
        if isinstance(v, (int, float)) and not isinstance(v, bool): buckets.setdefault(r.ts.replace(second=0, microsecond=0), []).append(v)
    return [{"ts": k.isoformat(), "value": round(median(v), 2), "n": len(v)} for k, v in sorted(buckets.items())]

@app.get("/api/workstations/{device_id}/latest")
def latest(device_id: str, _: User = Depends(current_user), db: DB = Depends(get_db)):
    return [{"module": m, "target": t, "status": r[0].status, "ts": r[0].ts.isoformat(), "error": r[0].error,
             "metrics": json.loads(r[0].metrics), "notes": json.loads(r[0].notes)}
            for (d, m, t), r in sorted(recent(db).items()) if d == device_id]

class Result(BaseModel):
    module: Literal["lan", "internet", "nas", "blaze", "blazeapi", "app", "workstation"]
    target: str = Field(min_length=1, max_length=200)
    status: Literal["ok", "degraded", "failed", "skipped", "unverified"]
    metrics: dict[str, float | int | bool | str | None] = Field(default_factory=dict, max_length=40)
    error: str | None = Field(default=None, max_length=500)
    notes: list[str] = Field(default_factory=list, max_length=10)
    ts: str | None = Field(default=None, max_length=40)        # when the agent measured it (agents upload in batches, so arrival time is later)

class Results(BaseModel):
    results: list[Result] = Field(max_length=100)
    run_id: int | None = None

def measured_at(v):
    """The agent's own measurement time, if believable (not future, not older than 15 min: guards against a wrong clock); otherwise arrival time."""
    try: t = aware(datetime.fromisoformat(str(v).replace("Z", "+00:00")))
    except (TypeError, ValueError): return now()
    n = now(); return t if n - timedelta(minutes=15) <= t <= n + timedelta(seconds=30) else n

_ingested = 0
@app.post("/api/agent/results")
def ingest(b: Results, d: Device = Depends(current_device), db: DB = Depends(get_db)):
    global _ingested
    run_id = None
    if b.run_id:
        j = db.scalar(select(DiagnosticJob).where(DiagnosticJob.run_id == b.run_id, DiagnosticJob.device_id == d.id, DiagnosticJob.state == "running"))
        run_id = b.run_id if j else None
    for r in b.results:
        db.add(Measurement(device_id=d.id, ts=measured_at(r.ts), module=r.module, target=r.target, status=r.status, error=r.error, run_id=run_id,
                           metrics=json.dumps({k: (v[:200] if isinstance(v, str) else v) for k, v in r.metrics.items()}),
                           notes=json.dumps([n[:300] for n in r.notes])))
    d.last_seen = now(); db.commit(); _ingested += 1
    if _ingested % 500 == 0:
        db.execute(delete(Measurement).where(Measurement.ts < now() - timedelta(days=settings.retention_days))); db.commit()
    return {"ok": True, "stored": len(b.results)}

@app.get("/api/settings/targets")
def targets(_: User = Depends(current_user)):
    return {**agent_config(), "note": "Edit .env on the server and restart to change these."}

@app.get("/api/audit")
def audit_log(_: User = Depends(require_admin), db: DB = Depends(get_db)):
    return [{"ts": a.ts.isoformat(), "actor": a.actor, "action": a.action, "detail": a.detail}
            for a in db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(200))]

_CC = {}
def live_correlation(db: DB, immediate=(), fresh=False):
    key = tuple(sorted(immediate))
    c = _CC.get(key)
    if c and not fresh and time.time() - c[0] < 10: return c[1], c[2]
    by = recent(db, 120, fresh)
    devices = [{"id": d.id, "name": d.name, "ip": d.ip, "status": device_status(d)} for d in db.scalars(select(Device).where(Device.revoked == False))]  # noqa: E712
    series = {k: [_row(r) for r in rows[:40]] for k, rows in by.items()}
    ds = build_devices(devices, series, _BASE, state_cfg(), immediate); fs = correlate(ds, corr_cfg())
    for f in fs: f["area"] = area_of(f); f["team"] = settings.teams[f["area"]]["name"]; f["fingerprint"] = fingerprint(f)
    _CC[key] = (time.time(), ds, fs); return ds, fs

@app.get("/api/correlation")
def correlation(_: User = Depends(current_user), db: DB = Depends(get_db)):
    ds, fs = live_correlation(db)
    return {**summarize(fs, ds), "findings": fs, "generated_at": now().isoformat(),
            "baseline_series": len(_BASE), "note": "Baselines need BASELINE_MIN_SAMPLES results per metric before they are used."}

@app.post("/api/baselines/refresh")
def baselines_refresh(u: User = Depends(require_admin)):
    refresh_baselines(); return {"ok": True, "series": len(_BASE)}

# ---------- one-click diagnostics ----------
class DiagReq(BaseModel):
    device_ids: list[str] = Field(min_length=1, max_length=100)

@app.post("/api/diagnostics")
def start_diag(b: DiagReq, u: User = Depends(require_admin), db: DB = Depends(get_db)):
    ids = sorted(set(b.device_ids)); devs = [db.get(Device, i) for i in ids]
    if any(d is None or d.revoked for d in devs): raise HTTPException(404, "Unknown or revoked device")
    run = DiagnosticRun(created_by=u.username, device_ids=json.dumps(ids)); db.add(run); db.commit()
    for d in devs:
        off = device_status(d) != "online"
        db.add(DiagnosticJob(run_id=run.id, device_id=d.id, state="failed" if off else "queued", finished_at=now() if off else None,
                             error="workstation offline (no recent heartbeat)" if off else None))
    db.commit(); audit(db, u.username, "diagnostic_started", f"run={run.id} devices={len(ids)}"); maybe_finalize(db, run)
    return {"run_id": run.id}

def maybe_finalize(db: DB, run: DiagnosticRun):
    if run.status != "running": return
    jobs = db.scalars(select(DiagnosticJob).where(DiagnosticJob.run_id == run.id)).all()
    for j in jobs:
        if j.state in ("queued", "running") and (now() - aware(j.created_at)).total_seconds() > settings.diag_timeout:
            j.state, j.error, j.finished_at = "timeout", f"no completion within {settings.diag_timeout}s", now()
    db.commit()
    if any(j.state in ("queued", "running") for j in jobs): return
    ds, fs = live_correlation(db, immediate={j.device_id for j in jobs if j.state == "done"}, fresh=True)
    cfg, per = state_cfg(), []
    for j in jobs:
        dv = db.get(Device, j.device_id); res = []
        for m in db.scalars(select(Measurement).where(Measurement.run_id == run.id, Measurement.device_id == j.device_id).order_by(Measurement.id)):
            met = json.loads(m.metrics)
            res.append(dict(module=m.module, target=m.target, status=m.status, metrics=met, notes=json.loads(m.notes), error=m.error,
                            deviations=deviations({k: v for k, v in met.items() if isinstance(v, (int, float)) and not isinstance(v, bool)},
                                                  _BASE.get((j.device_id, m.module, m.target), {}), cfg["factor"], cfg["min_samples"])))
        per.append(dict(name=dv.name if dv else j.device_id, state=j.state, error=j.error, results=res))
    sm = summarize(fs, ds)
    run.summary = json.dumps(dict(headline=sm["headline"], findings=fs, devices=per, generated_at=now().isoformat()))
    run.status = "complete" if all(j.state == "done" for j in jobs) else "partial"; run.finished_at = now(); db.commit()

def _run_dict(run, db):
    jobs = db.scalars(select(DiagnosticJob).where(DiagnosticJob.run_id == run.id).order_by(DiagnosticJob.id)).all()
    return {"id": run.id, "status": run.status, "created_at": run.created_at.isoformat(), "created_by": run.created_by,
            "finished_at": run.finished_at.isoformat() if run.finished_at else None,
            "jobs": [{"device": (db.get(Device, j.device_id).name), "state": j.state, "error": j.error, "steps": json.loads(j.steps)} for j in jobs],
            "summary": json.loads(run.summary) if run.summary else None}

@app.get("/api/diagnostics")
def list_diag(_: User = Depends(current_user), db: DB = Depends(get_db)):
    return [{"id": r.id, "created_at": r.created_at.isoformat(), "created_by": r.created_by, "status": r.status,
             "devices": len(json.loads(r.device_ids)), "headline": (json.loads(r.summary)["headline"] if r.summary else None)}
            for r in db.scalars(select(DiagnosticRun).order_by(DiagnosticRun.id.desc()).limit(50))]

@app.get("/api/diagnostics/{run_id}")
def get_diag(run_id: int, _: User = Depends(current_user), db: DB = Depends(get_db)):
    run = db.get(DiagnosticRun, run_id)
    if not run: raise HTTPException(404, "Unknown run")
    maybe_finalize(db, run); return _run_dict(run, db)

@app.get("/api/diagnostics/{run_id}/report.pdf")
def diag_pdf(run_id: int, _: User = Depends(current_user), db: DB = Depends(get_db)):
    run = db.get(DiagnosticRun, run_id)
    if not run: raise HTTPException(404, "Unknown run")
    maybe_finalize(db, run)
    return Response(build_pdf(_run_dict(run, db)), media_type="application/pdf", headers={"Content-Disposition": f"attachment; filename=pulsecheck-diagnostic-{run_id}.pdf"})

# agent side of a diagnostic: poll, report progress, complete. Only the approved kind below exists.
@app.get("/api/agent/jobs")
def claim_job(d: Device = Depends(current_device), db: DB = Depends(get_db)):
    j = db.scalar(select(DiagnosticJob).where(DiagnosticJob.device_id == d.id, DiagnosticJob.state == "queued").order_by(DiagnosticJob.id).limit(1))
    if not j: return {"jobs": []}
    j.state, j.started_at = "running", now(); db.commit()
    return {"jobs": [{"job_id": j.id, "run_id": j.run_id, "kind": "full_diagnostic"}]}

def _own_job(job_id, d, db):
    j = db.get(DiagnosticJob, job_id)
    if not j or j.device_id != d.id or j.state != "running": raise HTTPException(404, "No such running job")
    return j

class Prog(BaseModel):
    step: str = Field(max_length=32); state: Literal["running", "done"]; count: int = Field(default=0, ge=0, le=1000); worst: str | None = Field(default=None, max_length=12)

@app.post("/api/agent/jobs/{job_id}/progress")
def job_progress(job_id: int, b: Prog, d: Device = Depends(current_device), db: DB = Depends(get_db)):
    j = _own_job(job_id, d, db); steps = [x for x in json.loads(j.steps) if x["step"] != b.step] + [b.model_dump()]
    j.steps = json.dumps(steps); db.commit(); return {"ok": True}

class Done(BaseModel):
    ok: bool; error: str | None = Field(default=None, max_length=300)

@app.post("/api/agent/jobs/{job_id}/complete")
def job_complete(job_id: int, b: Done, d: Device = Depends(current_device), db: DB = Depends(get_db)):
    j = _own_job(job_id, d, db); j.state, j.error, j.finished_at = ("done" if b.ok else "failed"), b.error, now(); db.commit()
    run = db.get(DiagnosticRun, j.run_id); maybe_finalize(db, run); return {"ok": True}

# ---------- incidents, alerts, responsibility ----------
_pending = {}

def inc_dict(i: Incident):
    return {"id": i.id, "component": i.component, "area": i.area, "team": i.team, "label": i.label, "confidence": i.confidence, "severity": i.severity,
            "peak_severity": i.peak_severity, "status": i.status, "started_at": aware(i.started_at).isoformat(), "detected_at": aware(i.detected_at).isoformat(),
            "last_seen": aware(i.last_seen).isoformat(), "recovered_at": aware(i.recovered_at).isoformat() if i.recovered_at else None,
            "detection_method": i.detection_method, "affected_count": i.affected_count, "total_reporting": i.total_reporting,
            "affected_devices": json.loads(i.affected_devices), "evidence": json.loads(i.evidence), "recommended_action": i.recommended_action,
            "resolution_notes": i.resolution_notes, "acknowledged_by": i.acknowledged_by}

def send_alert(db: DB, i: Incident, kind: str):
    try: res = dispatch(settings.alerts, inc_dict(i), kind, settings.teams[i.area]["email"])
    except Exception as e: res = [dict(channel="dispatch", ok=False, error=str(e)[:200])]
    for r in res:
        db.add(AlertLog(incident_id=i.id, kind=kind, channel=r["channel"], ok=r["ok"], error=r["error"]))
        if not r["ok"]: log.warning("Alert delivery failed (%s): %s", r["channel"], r["error"])
    db.commit()

def eval_incidents():
    """Turn the live correlation into incidents. Skips evaluation when nothing is reporting, so silence is never read as recovery."""
    global _pending
    with SessionLocal() as db:
        ds, fs = live_correlation(db)
        if not any(d["components"] for d in ds): return
        opens = [{"id": i.id, "fingerprint": i.fingerprint, "clear_count": i.clear_count} for i in db.scalars(select(Incident).where(Incident.status == "open"))]
        actions, _pending = evaluate(opens, fs, _pending, dict(open_after=settings.incident_open_after, recover_after=settings.incident_recover_after))
        for kind, iid, f in actions:
            if kind == "open":
                i = Incident(fingerprint=f["fingerprint"], component=f["component"], area=f["area"], team=f["team"], label=f["label"], confidence=f["confidence"],
                             severity=f["severity"], peak_severity=f["severity"], detection_method=detection_method(f, ds), affected_count=f["affected_count"],
                             total_reporting=f["total_reporting"], affected_devices=json.dumps(f["affected_devices"]), evidence=json.dumps(f["evidence"]),
                             recommended_action=f["recommended_action"], started_at=datetime.fromisoformat(f["first_detected"]) if f.get("first_detected") else now())
                db.add(i); db.commit(); audit(db, "system", "incident_opened", f"#{i.id} {i.component}"); send_alert(db, i, "opened")
            elif kind == "update":
                i = db.get(Incident, iid); up = SEV[f["severity"]] > SEV[i.severity]
                i.last_seen, i.clear_count, i.label, i.confidence, i.severity = now(), 0, f["label"], f["confidence"], f["severity"]
                if SEV[f["severity"]] > SEV[i.peak_severity]: i.peak_severity = f["severity"]
                i.affected_count, i.total_reporting, i.affected_devices, i.evidence, i.recommended_action = f["affected_count"], f["total_reporting"], json.dumps(f["affected_devices"]), json.dumps(f["evidence"]), f["recommended_action"]
                db.commit()
                if up and f["severity"] == "critical": send_alert(db, i, "escalated")
            elif kind == "clear_tick":
                db.get(Incident, iid).clear_count = f; db.commit()
            elif kind == "resolve":
                i = db.get(Incident, iid); i.status, i.recovered_at = "recovered", now(); db.commit()
                audit(db, "system", "incident_recovered", f"#{i.id}"); send_alert(db, i, "recovered")

def _incident_loop():
    time.sleep(20)
    while True:
        try: eval_incidents()
        except Exception: log.exception("incident evaluation failed")
        time.sleep(max(10, settings.incident_eval_seconds))

@app.get("/api/incidents")
def incidents(status: str = "", area: str = "", limit: int = 200, _: User = Depends(current_user), db: DB = Depends(get_db)):
    q = select(Incident).order_by(Incident.id.desc()).limit(min(limit, 1000))
    if status in ("open", "recovered"): q = q.where(Incident.status == status)
    if area: q = q.where(Incident.area == area)
    return [inc_dict(i) for i in db.scalars(q)]

def _names(db): return {d.id: d.name for d in db.scalars(select(Device))}

def _mrows(db, lo, hi, names):
    return [dict(ts=aware(m.ts).isoformat(), device=names.get(m.device_id, m.device_id), module=m.module, target=m.target, status=m.status, metrics=json.loads(m.metrics))
            for m in db.scalars(select(Measurement).where(Measurement.ts >= lo, Measurement.ts <= hi).order_by(Measurement.ts).limit(100000))]

def incident_evidence(db, i: Incident):
    names, start = _names(db), aware(i.started_at); end = aware(i.recovered_at) if i.recovered_at else now()
    return ev_mod.build(inc_dict(i), _mrows(db, start, end, names), _mrows(db, start - timedelta(minutes=60), start - timedelta(seconds=1), names))

@app.get("/api/incidents/{incident_id}/evidence")
def incident_ev(incident_id: int, _: User = Depends(current_user), db: DB = Depends(get_db)):
    i = db.get(Incident, incident_id)
    if not i: raise HTTPException(404, "Unknown incident")
    return incident_evidence(db, i)

@app.get("/api/incidents/{incident_id}/report.pdf")
def incident_pdf(incident_id: int, _: User = Depends(current_user), db: DB = Depends(get_db)):
    i = db.get(Incident, incident_id)
    if not i: raise HTTPException(404, "Unknown incident")
    return Response(build_incident_pdf(incident_evidence(db, i)), media_type="application/pdf", headers={"Content-Disposition": f"attachment; filename=pulsecheck-incident-{incident_id}.pdf"})

def _parse_at(at):
    try: d = datetime.fromisoformat(at.replace("Z", "+00:00"))
    except ValueError: raise HTTPException(400, "Time must look like 2026-12-01T15:15:00Z")
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)

def moment_view(db: DB, t, minutes=10):
    """What PulseCheck saw around time t, using only measurements stored for that time."""
    names = _names(db); minutes = min(max(minutes, 1), 120)
    rows = db.scalars(select(Measurement).where(Measurement.ts >= t - timedelta(minutes=60), Measurement.ts <= t + timedelta(minutes=1)).order_by(Measurement.ts.desc()).limit(200000)).all()
    if not rows:
        return dict(at=t.isoformat(), headline="Insufficient evidence: no measurements were recorded around that time (PulseCheck may have been off, or the data is older than the retention period).",
                    findings=[], components=[], incidents=[], reporting=0)
    by = {}
    for r in rows: by.setdefault((r.device_id, r.module, r.target), []).append(r)
    present = {k[0] for k, v in by.items() if aware(v[0].ts) >= t - timedelta(minutes=5)}
    devices = [dict(id=d.id, name=d.name, ip=d.ip, status="online") for d in db.scalars(select(Device).where(Device.revoked == False)) if d.id in present]  # noqa: E712
    ds = build_devices(devices, {k: [_row(r) for r in v[:40]] for k, v in by.items()}, _BASE, state_cfg()); fs = correlate(ds, corr_cfg())
    for f in fs: f["area"] = area_of(f); f["team"] = settings.teams[f["area"]]["name"]; f["fingerprint"] = fingerprint(f)
    near = [dict(ts=aware(r.ts).isoformat(), device=names.get(r.device_id, r.device_id), module=r.module, target=r.target, status=r.status, metrics=json.loads(r.metrics))
            for r in rows if aware(r.ts) >= t - timedelta(minutes=minutes)]
    incs = [inc_dict(i) for i in db.scalars(select(Incident).where(Incident.started_at <= t).order_by(Incident.id.desc()).limit(50)) if not i.recovered_at or aware(i.recovered_at) >= t]
    return {**summarize(fs, ds), "at": t.isoformat(), "findings": fs, "components": components_at(near), "incidents": incs,
            "note": "Evaluated from the stored measurements for that time, using today's learned baselines."}

@app.get("/api/timeline")
def timeline(at: str, minutes: int = 10, _: User = Depends(current_user), db: DB = Depends(get_db)):
    t = _parse_at(at); v = moment_view(db, t, minutes)
    v["storigen"] = state_at([(m.ts, m.state) for m in db.scalars(select(StorigenMark).where(StorigenMark.ts <= t))], t)     # "on" | "off" | None (not recorded)
    return v

@app.get("/api/timeline/report.pdf")
def timeline_pdf(at: str, minutes: int = 10, u: User = Depends(current_user), db: DB = Depends(get_db)):
    v = moment_view(db, _parse_at(at), minutes)
    run = dict(id="-", title="Point-in-time diagnosis", status="as of " + v["at"], created_at=now().isoformat(), created_by=u.username, summary=dict(headline=v["headline"], findings=v["findings"], devices=[], components=v["components"]))
    return Response(build_pdf(run), media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=pulsecheck-moment.pdf"})

# ---------- Storigen ON/OFF test: the operator switches Storigen by hand and records it here ----------
class MarkIn(BaseModel):
    state: Literal["on", "off"]
    note: str = Field(default="", max_length=300)
    minutes_ago: int = Field(default=0, ge=0, le=240)          # "I switched it 3 minutes ago"

def _marks(db: DB, limit=500):
    return db.scalars(select(StorigenMark).order_by(StorigenMark.ts.desc(), StorigenMark.id.desc()).limit(limit)).all()

def _mark_dict(m): return {"id": m.id, "ts": aware(m.ts).isoformat(), "state": m.state, "note": m.note, "actor": m.actor}

@app.get("/api/storigen/state")
def storigen_state(_: User = Depends(current_user), db: DB = Depends(get_db)):
    ms = _marks(db, 20); cur = ms[0] if ms else None
    return {"state": cur.state if cur else "unknown", "since": aware(cur.ts).isoformat() if cur else None, "marks": [_mark_dict(m) for m in ms],
            "probes_enabled": bool(settings.targets().get("blazeapi"))}

@app.post("/api/storigen/state")
def storigen_set(b: MarkIn, u: User = Depends(require_admin), db: DB = Depends(get_db)):
    t = now() - timedelta(minutes=b.minutes_ago); ms = _marks(db, 1); last = ms[0] if ms else None
    if last and last.state == b.state: raise HTTPException(409, f"Storigen is already recorded as {b.state.upper()} (since {aware(last.ts).astimezone().strftime('%d %b %H:%M')}).")
    if last and t <= aware(last.ts): raise HTTPException(400, "That time is not after the previous switch. Use a smaller 'minutes ago'.")
    m = StorigenMark(ts=t, state=b.state, note=b.note.strip(), actor=u.username); db.add(m); db.commit()
    audit(db, u.username, "storigen_" + b.state, f"switched {b.minutes_ago} min ago; {m.note}")
    return _mark_dict(m)

@app.delete("/api/storigen/marks/{mark_id}")
def storigen_unmark(mark_id: int, u: User = Depends(require_admin), db: DB = Depends(get_db)):
    m = db.get(StorigenMark, mark_id)
    if not m: raise HTTPException(404, "Unknown mark")
    db.delete(m); db.commit(); audit(db, u.username, "storigen_mark_deleted", f"#{mark_id} {m.state}"); return {"ok": True}

def storigen_data(db: DB, hours: int):
    end = now(); start = end - timedelta(hours=min(max(hours, 1), 720))
    marks = [(m.ts, m.state) for m in db.scalars(select(StorigenMark).order_by(StorigenMark.ts))]
    rows = [dict(ts=r.ts, device=r.device_id, module=r.module, target=r.target, status=r.status, metrics=json.loads(r.metrics))
            for r in db.scalars(select(Measurement).where(Measurement.module.in_(PROBE_MODULES), Measurement.ts >= start).order_by(Measurement.ts).limit(400000))]
    return build_report(marks, rows, start, end, settings.storigen_settle, settings.storigen_min_samples)

@app.get("/api/storigen/report")
def storigen_report(hours: int = 24, _: User = Depends(current_user), db: DB = Depends(get_db)):
    return storigen_data(db, hours)

@app.get("/api/storigen/report.html")
def storigen_report_html(hours: int = 24, fragment: bool = False, _: User = Depends(current_user), db: DB = Depends(get_db)):
    rep = storigen_data(db, hours); body = render_fragment(rep) if fragment else render_html(rep)
    h = {} if fragment else {"Content-Disposition": "attachment; filename=storigen-on-off-report.html"}
    return Response(body, media_type="text/html; charset=utf-8", headers=h)

@app.get("/api/incidents/{incident_id}")
def incident(incident_id: int, _: User = Depends(current_user), db: DB = Depends(get_db)):
    i = db.get(Incident, incident_id)
    if not i: raise HTTPException(404, "Unknown incident")
    alerts = [{"ts": aware(a.ts).isoformat(), "kind": a.kind, "channel": a.channel, "ok": a.ok, "error": a.error}
              for a in db.scalars(select(AlertLog).where(AlertLog.incident_id == incident_id).order_by(AlertLog.id))]
    return {**inc_dict(i), "alerts": alerts}

class IncidentEdit(BaseModel):
    resolution_notes: str | None = Field(default=None, max_length=2000); acknowledge: bool = False

@app.patch("/api/incidents/{incident_id}")
def edit_incident(incident_id: int, b: IncidentEdit, u: User = Depends(require_admin), db: DB = Depends(get_db)):
    i = db.get(Incident, incident_id)
    if not i: raise HTTPException(404, "Unknown incident")
    if b.resolution_notes is not None: i.resolution_notes = b.resolution_notes
    if b.acknowledge: i.acknowledged_by = u.username
    db.commit(); audit(db, u.username, "incident_edited", f"#{incident_id}"); return inc_dict(i)

@app.post("/api/alerts/test")
def alert_test(u: User = Depends(require_admin), db: DB = Depends(get_db)):
    fake = dict(label="Likely cause", component="Test alert", severity="warning", peak_severity="warning", team="IT operations", affected_count=0, total_reporting=0,
                started_at=now().isoformat(), detection_method="manual test", confidence="n/a", evidence=[dict(label="Info", text="This is a test of PulseCheck alert delivery.")], recommended_action="None")
    res = dispatch(settings.alerts, fake, "test", settings.teams["unknown"]["email"]); audit(db, u.username, "alert_test", json.dumps(res))
    return {"results": res or [{"channel": "none", "ok": False, "error": "No alert channel configured (ALERT_EMAIL_TO + SMTP_HOST, or ALERT_WEBHOOK_URL)"}]}

@app.get("/api/responsibility")
def responsibility(_: User = Depends(current_user), db: DB = Depends(get_db)):
    by = recent(db); ds, fs = live_correlation(db)
    areas = [("nas", "NAS", summary(by, "nas")), ("network", "Local network", summary(by, "lan", "gateway")), ("internet", "Internet", summary(by, "internet", "internet")),
             ("blaze", "Blaze NRCS", summary(by, "blaze")), ("app", "Other applications", summary(by, "app")), ("workstation", "Workstations", summary(by, "workstation", "self"))]
    since = now() - timedelta(days=30); out = []
    for a, label, sm in areas:
        if a == "app" and sm["state"] == "not_measured": continue
        top = next((f for f in fs if f["area"] == a), None)
        out.append({"area": a, "label": label, "state": sm["state"], "reporting": sm["reporting"], "affected": sm["affected"], "team": settings.teams[a]["name"],
                    "contact": settings.teams[a]["email"], "metrics": sm["metrics"],
                    "open_incidents": db.scalar(select(func.count(Incident.id)).where(Incident.area == a, Incident.status == "open")),
                    "incidents_30d": db.scalar(select(func.count(Incident.id)).where(Incident.area == a, Incident.detected_at >= since)),
                    "culprit": {"component": top["component"], "label": top["label"], "confidence": top["confidence"]} if top else None})
    return {**summarize(fs, ds), "areas": out, "culprit": fs[0] if fs else None}

# ---------- user management ----------
@app.get("/api/auth/me")
def me(u: User = Depends(current_user)): return {"username": u.username, "role": u.role}

@app.post("/api/auth/logout")
def logout(authorization: str = Header(default=""), _: User = Depends(current_user), db: DB = Depends(get_db)):
    s_ = db.get(Session, token_hash(authorization[7:]))
    if s_: db.delete(s_); db.commit()
    return {"ok": True}

class NewUser(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    password: str = Field(min_length=1, max_length=256); role: Literal["admin", "viewer"] = "viewer"

@app.get("/api/users")
def users(_: User = Depends(require_admin), db: DB = Depends(get_db)):
    return [{"id": x.id, "username": x.username, "role": x.role, "created_at": x.created_at.isoformat()} for x in db.scalars(select(User).order_by(User.username))]

@app.post("/api/users")
def add_user(b: NewUser, a: User = Depends(require_admin), db: DB = Depends(get_db)):
    m = check_password(b.password, b.username)
    if m: raise HTTPException(422, m)
    if db.scalar(select(User).where(User.username == b.username)): raise HTTPException(409, "Username already exists")
    db.add(User(username=b.username, password_hash=hash_password(b.password), role=b.role)); db.commit(); audit(db, a.username, "user_created", f"{b.username} ({b.role})")
    return {"ok": True}

@app.delete("/api/users/{user_id}")
def del_user(user_id: int, a: User = Depends(require_admin), db: DB = Depends(get_db)):
    t = db.get(User, user_id)
    if not t: raise HTTPException(404, "Unknown user")
    if t.id == a.id: raise HTTPException(400, "You cannot delete your own account")
    if t.role == "admin" and db.scalar(select(func.count(User.id)).where(User.role == "admin")) <= 1: raise HTTPException(400, "Cannot delete the last admin")
    db.execute(delete(Session).where(Session.user_id == t.id)); db.delete(t); db.commit(); audit(db, a.username, "user_deleted", t.username); return {"ok": True}

class PwChange(BaseModel):
    current: str = Field(max_length=256); new: str = Field(max_length=256)

@app.post("/api/auth/password")
def change_pw(b: PwChange, authorization: str = Header(default=""), u: User = Depends(current_user), db: DB = Depends(get_db)):
    if not verify_password(b.current, u.password_hash): raise HTTPException(403, "Current password is wrong")
    m = check_password(b.new, u.username)
    if m: raise HTTPException(422, m)
    u.password_hash = hash_password(b.new); keep = token_hash(authorization[7:])
    db.execute(delete(Session).where(Session.user_id == u.id, Session.token_hash != keep)); db.commit(); audit(db, u.username, "password_changed"); return {"ok": True}

@app.get("/")
def index(): return FileResponse(STATIC / "index.html")
app.mount("/static", StaticFiles(directory=STATIC), name="static")
