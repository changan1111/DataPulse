from datetime import datetime, timezone
from sqlalchemy import String, Float, Integer, DateTime, Boolean, Text, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column
from .db import Base

def now(): return datetime.now(timezone.utc)

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(300))
    role: Mapped[str] = mapped_column(String(16), default="viewer")  # admin | viewer
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)

class Session(Base):
    __tablename__ = "sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

class Device(Base):
    __tablename__ = "devices"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)  # agent-generated UUID
    token_hash: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(128))
    os: Mapped[str] = mapped_column(String(128), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    agent_version: Mapped[str] = mapped_column(String(32), default="")
    enrolled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    role: Mapped[str] = mapped_column(String(12), default="workstation")  # workstation | probe | central

class Heartbeat(Base):
    """One row per heartbeat: real measured workstation metrics (NULL = not measured)."""
    __tablename__ = "heartbeats"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    cpu: Mapped[float | None] = mapped_column(Float, nullable=True)
    mem: Mapped[float | None] = mapped_column(Float, nullable=True)
    disk_used: Mapped[float | None] = mapped_column(Float, nullable=True)
    disk_free_gb: Mapped[float | None] = mapped_column(Float, nullable=True)
    net_errors: Mapped[int | None] = mapped_column(Integer, nullable=True)
    net_drops: Mapped[int | None] = mapped_column(Integer, nullable=True)

class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    actor: Mapped[str] = mapped_column(String(128))
    action: Mapped[str] = mapped_column(String(64))
    detail: Mapped[str] = mapped_column(Text, default="")

class Measurement(Base):
    """One diagnostic result from one workstation. status: ok|degraded|failed|skipped|unverified."""
    __tablename__ = "measurements"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    module: Mapped[str] = mapped_column(String(16), index=True)
    target: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(12))
    metrics: Mapped[str] = mapped_column(Text, default="{}")
    notes: Mapped[str] = mapped_column(Text, default="[]")
    error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    run_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)

class Baseline(Base):
    """Learned normal value (median / p90) of one metric for one workstation and target."""
    __tablename__ = "baselines"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    module: Mapped[str] = mapped_column(String(16))
    target: Mapped[str] = mapped_column(String(200))
    key: Mapped[str] = mapped_column(String(40))
    median: Mapped[float] = mapped_column(Float)
    p90: Mapped[float] = mapped_column(Float)
    n: Mapped[int] = mapped_column(Integer)
    updated: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)

class DiagnosticRun(Base):
    __tablename__ = "diagnostic_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    created_by: Mapped[str] = mapped_column(String(64))
    device_ids: Mapped[str] = mapped_column(Text, default="[]")
    status: Mapped[str] = mapped_column(String(12), default="running")  # running | complete | partial
    summary: Mapped[str] = mapped_column(Text, default="")
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

class DiagnosticJob(Base):
    __tablename__ = "diagnostic_jobs"
    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("diagnostic_runs.id"), index=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id"), index=True)
    state: Mapped[str] = mapped_column(String(12), default="queued")  # queued|running|done|failed|timeout
    steps: Mapped[str] = mapped_column(Text, default="[]")
    error: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(300), index=True)
    component: Mapped[str] = mapped_column(String(300))
    area: Mapped[str] = mapped_column(String(16), index=True)
    team: Mapped[str] = mapped_column(String(120), default="")
    label: Mapped[str] = mapped_column(String(32))
    confidence: Mapped[str] = mapped_column(String(8))
    severity: Mapped[str] = mapped_column(String(10))
    peak_severity: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(10), default="open", index=True)  # open | recovered
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)   # when the problem began (first bad measurement)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)  # when PulseCheck opened the incident
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    recovered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    detection_method: Mapped[str] = mapped_column(String(120), default="")
    affected_count: Mapped[int] = mapped_column(Integer, default=0)
    total_reporting: Mapped[int] = mapped_column(Integer, default=0)
    affected_devices: Mapped[str] = mapped_column(Text, default="[]")
    evidence: Mapped[str] = mapped_column(Text, default="[]")
    recommended_action: Mapped[str] = mapped_column(Text, default="")
    resolution_notes: Mapped[str] = mapped_column(Text, default="")
    acknowledged_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    clear_count: Mapped[int] = mapped_column(Integer, default=0)

class AlertLog(Base):
    __tablename__ = "alert_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(Integer, index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    kind: Mapped[str] = mapped_column(String(12))
    channel: Mapped[str] = mapped_column(String(200))
    ok: Mapped[bool] = mapped_column(Boolean)
    error: Mapped[str | None] = mapped_column(String(300), nullable=True)

class StorigenMark(Base):
    """The operator's record of Storigen being switched ON or OFF (by hand, from the dashboard toggle)."""
    __tablename__ = "storigen_marks"
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)   # when the switch really happened (may be back-dated)
    state: Mapped[str] = mapped_column(String(3))            # on | off
    note: Mapped[str] = mapped_column(String(300), default="")
    actor: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
