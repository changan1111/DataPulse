"""Evidence for hand-over to a NAS team, vendor or ISP (pure logic). Numbers they can check, with what was normal
before, and what else was normal at the same time. Never claims more than the measurements show."""
from datetime import datetime, timezone
from statistics import median
from .baseline import LOWER, deviations

KEYS = {"nas": ["tcp_connect_ms", "list_ms", "stat_ms", "open_ms", "read_mbps", "write_mbps"],
        "blaze": ["dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "total_ms"], "blazeapi": ["connect_ms", "ttfb_ms", "total_ms"], "app": ["dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "total_ms"],
        "internet": ["dns_ms", "https_total_ms", "loss_pct"], "lan": ["latency_ms", "loss_pct"], "workstation": ["cpu", "mem"]}
LABEL = {"tcp_connect_ms": "Connection to the NAS opens (ms)", "list_ms": "Folder listing (ms)", "stat_ms": "File lookup (ms)", "open_ms": "File open (ms)",
         "read_mbps": "Read speed (MB/s)", "write_mbps": "Write speed (MB/s)", "dns_ms": "Name lookup (ms)", "connect_ms": "Connection opens (ms)",
         "tls_ms": "Secure handshake (ms)", "ttfb_ms": "Wait for first answer (ms)", "total_ms": "Total response (ms)", "https_total_ms": "Website total (ms)",
         "loss_pct": "Packets lost (%)", "latency_ms": "Latency (ms)", "cpu": "CPU load (%)", "mem": "Memory use (%)"}
AREA_MODULES = {"nas": {"nas"}, "network": {"lan"}, "internet": {"internet"}, "blaze": {"blaze"}, "app": {"app"}, "workstation": {"workstation"}}
AREA_NAME = {"nas": "NAS", "network": "local network", "internet": "internet connection", "blaze": "Blaze", "app": "application", "workstation": "workstation", "unknown": "IT"}
STORE = {"list_ms", "stat_ms", "open_ms", "read_mbps", "write_mbps"}

def _num(v): return isinstance(v, (int, float)) and not isinstance(v, bool)
def _vals(rows, k): return [r["metrics"][k] for r in rows if _num(r["metrics"].get(k))]
def _med(rows, k):
    v = _vals(rows, k); return round(median(v), 1) if v else None
def _worst(rows, k):
    v = _vals(rows, k); return (min(v) if k in LOWER else max(v)) if v else None
def _dt(s): d = datetime.fromisoformat(str(s).replace("Z", "+00:00")); return d if d.tzinfo else d.replace(tzinfo=timezone.utc)

def comp_label(module, target):
    return {"lan": "Local network gateway" if target == "gateway" else f"LAN server {target}", "internet": "Internet", "nas": f"NAS '{target}'",
            "blaze": "Blaze", "blazeapi": f"Blaze API ({target})", "app": target, "workstation": "The measuring machine's own load"}.get(module, target)

def table(module, target, during, before):
    rows = []
    for k in KEYS.get(module, []):
        bm, dm = _med(before, k), _med(during, k)
        if dm is None: continue
        dev = deviations({k: dm}, {k: {"median": bm, "n": 999}}, 2.0, 1) if bm is not None else []
        rows.append(dict(key=k, label=LABEL[k], before=bm, during=dm, worst=_worst(during, k), elevated=bool(dev)))
    st = [r["status"] for r in during]; n = len(st) or 1
    return dict(module=module, target=target, label=comp_label(module, target), samples=len(during), ok_pct=round(100 * st.count("ok") / n),
                failed=st.count("failed"), timeouts=sum(1 for r in during if r["metrics"].get("timeout") is True), metrics=rows)

def _lc(x): return x[0].lower() + x[1:] if x[1:2].islower() else x
def _arrow(m): return f"{m['before']} -> {m['during']}" if m["before"] is not None else f"{m['during']} (no earlier data)"

def sentence(t):
    el = {m["key"]: m for m in t["metrics"] if m["elevated"]}; mod, lab = t["module"], t["label"]
    if mod == "nas":
        if el.keys() & STORE and "tcp_connect_ms" not in el:
            return f"{lab}: connections to the NAS opened normally, but " + ", ".join(f"{_lc(m['label'])} went {_arrow(m)}" for k, m in el.items() if k in STORE) + ". The NAS accepted connections yet was slow serving files."
        if "tcp_connect_ms" in el: return f"{lab}: opening a connection to the NAS was slow ({_arrow(el['tcp_connect_ms'])} ms), which points at the network path to it."
    if mod in ("blaze", "app"):
        if "ttfb_ms" in el and not (el.keys() & {"dns_ms", "connect_ms", "tls_ms"}): return f"{lab}: the connection opened normally but the wait for the first answer went {_arrow(el['ttfb_ms'])} ms. The application or its backend was slow to respond."
        if el.keys() & {"dns_ms", "connect_ms", "tls_ms"}: return f"{lab}: the connection stage was slow ({', '.join(_lc(m['label']) + ' ' + _arrow(m) for k, m in el.items() if k in ('dns_ms', 'connect_ms', 'tls_ms'))}), which points at the network or the server's connection handling."
    if mod == "internet" and t["ok_pct"] == 0 and t["samples"]: return f"{lab}: every internet test failed during this period ({t['samples']} checks)."
    if el: return f"{lab}: " + ", ".join(f"{_lc(m['label'])} {_arrow(m)}" for m in el.values()) + "."
    if t["failed"]: return f"{lab}: {t['failed']} of {t['samples']} checks failed" + (f", {t['timeouts']} timed out." if t["timeouts"] else ".")
    return None

def build(inc, during, before):
    """inc: incident dict; during/before: measurement rows {ts, device, module, target, status, metrics}."""
    area = inc.get("area", "unknown"); mine = AREA_MODULES.get(area, set())
    gd, gb = {}, {}
    for rows, g in ((during, gd), (before, gb)):
        for r in rows:
            if (r["module"] == "workstation" and r["target"] != "self") or (r["module"] == "internet" and r["target"] != "internet"): continue
            g.setdefault((r["module"], r["target"]), []).append(r)
    tabs = [table(m, t, rows, gb.get((m, t), [])) for (m, t), rows in sorted(gd.items())]
    affected = [t for t in tabs if t["module"] in mine]; other = [t for t in tabs if t["module"] not in mine]
    findings = [s for s in (sentence(t) for t in affected) if s]
    normal = [f"{t['label']} was normal at the same time ({t['ok_pct']}% of {t['samples']} checks OK)." for t in other
              if t["ok_pct"] >= 90 and not any(m["elevated"] for m in t["metrics"])]
    also = [s for s in (sentence(t) for t in other if t["ok_pct"] < 90 or any(m["elevated"] for m in t["metrics"])) if s]
    if not findings and also: findings, also = also, []  # e.g. a slow network path shows up in the NAS/Blaze figures, not at the gateway
    last = max((r["ts"] for r in during), default=None)  # an ongoing incident lasts until the latest measurement
    start, end = _dt(inc["started_at"]), (_dt(inc["recovered_at"]) if inc.get("recovered_at") else (_dt(last) if last else datetime.now(timezone.utc)))
    dur = max(0, int((end - start).total_seconds() // 60)); devices = sorted({r["device"] for r in during})
    limit = "These results were measured from one location only, so they cannot show whether other workstations were affected." if len(devices) <= 1 else ""
    when = f"{inc['started_at']} to {inc['recovered_at'] or 'still ongoing'} ({dur} min)"
    lines = [f"Subject: PulseCheck evidence of slowdown - {inc['component']}", "", f"Hello {inc['team']},", "",
             f"PulseCheck measured a slowdown that points to your area ({AREA_NAME.get(area, 'IT')}).", f"When: {when}", f"Measured from: {', '.join(devices) or 'n/a'}", ""]
    lines += ["What we measured (normal -> during):"] + [f"- {s}" for s in findings] if findings else ["Measurements are in the attached report."]
    if normal: lines += ["", "For comparison, these were normal at the same time:"] + [f"- {s}" for s in normal]
    if also: lines += ["", "Other components also affected:"] + [f"- {s}" for s in also]
    if limit: lines += ["", limit]
    lines += ["", "Full evidence report attached. Please investigate on your side and reply with your findings."]
    return dict(incident=dict(id=inc.get("id"), component=inc["component"], team=inc["team"], area=area, label=inc["label"], confidence=inc["confidence"], severity=inc["severity"],
                              started_at=inc["started_at"], detected_at=inc.get("detected_at"), recovered_at=inc.get("recovered_at"), duration_min=dur, measured_from=devices),
                affected=affected, other=other, findings=findings, normal=normal, also=also, limit=limit, message="\n".join(lines))
