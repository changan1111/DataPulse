"""Turns raw measurement rows into per-workstation component states for the correlation engine."""
import re
from collections import namedtuple
from .baseline import effective_statuses
from .states import device_state

Row = namedtuple("Row", "ts status metrics notes error")  # rows are passed newest-first
BAD = ("degraded", "failed")

def comp_key(module, target):
    if target == "module": return None  # a crashed diagnostic module is shown, not correlated
    return {"lan": "gateway" if target == "gateway" else f"lan:{target}", "internet": "internet" if target == "internet" else None,
            "nas": f"nas:{target}", "blaze": "blaze", "app": f"app:{target}",
            "workstation": "workstation" if target == "self" else None}.get(module)

def series_state(rows, base, cfg, immediate=False):
    n, w = (1, 1) if immediate else (cfg["n"], cfg["w"])
    rows = rows[:cfg.get("scan", 40)]
    eff = effective_statuses([(r.status, r.metrics) for r in rows], base or {}, cfg["factor"], cfg["min_samples"], w)
    state = device_state([e for e, _ in eff], n)
    since = None
    if state in BAD:
        for r, (e, _) in zip(rows, eff):
            if e in ("skipped", "unverified"): continue
            if e in BAD: since = r.ts
            else: break
    top, devs = rows[0], eff[0][1]
    keys = [d["key"] for d in devs]
    for ln in top.notes:
        m = re.match(r"([a-z_]+)=", ln)
        if m: keys.append(m.group(1))
    if top.metrics.get("host_reachable") is False or any("TCP port" in x for x in top.notes): keys.append("host_reachable")
    return dict(state=state, since=since, metrics=top.metrics, notes=list(top.notes), error=top.error,
                bad_keys=sorted(set(keys)), deviations=devs)

def build_devices(devices, series, base, cfg, immediate=()):
    """devices: [{id,name,ip,status}]; series: {(device,module,target): [Row newest-first]}."""
    comps = {}
    for (did, mod, tg), rows in series.items():
        k = comp_key(mod, tg)
        if k and rows: comps.setdefault(did, {})[k] = series_state(rows, base.get((did, mod, tg)), cfg, did in immediate)
    return [dict(id=d["id"], name=d["name"], ip=d.get("ip", ""), components=comps.get(d["id"], {}))
            for d in devices if d.get("status") == "online"]
