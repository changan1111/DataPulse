"""Baselines, moving averages and baseline-aware status (pure logic, no DB)."""
from statistics import median

# metric -> absolute floor: a deviation must also exceed this to count (avoids flagging 2ms -> 5ms)
HIGHER = {"list_ms": 40, "stat_ms": 20, "open_ms": 20, "tcp_connect_ms": 20, "latency_ms": 15, "total_ms": 150,
          "ttfb_ms": 100, "dns_ms": 50, "connect_ms": 30, "tls_ms": 40, "https_total_ms": 150, "loss_pct": 2}
LOWER = {"read_mbps": 5, "write_mbps": 5}
TRACKED = set(HIGHER) | set(LOWER)
NEUTRAL = ("skipped", "unverified")

def _num(v): return isinstance(v, (int, float)) and not isinstance(v, bool)

def moving_avg(vals, w):
    v = [x for x in vals[:w] if _num(x)]
    return sum(v) / len(v) if v else None

def make_baseline(values):
    v = sorted(x for x in values if _num(x))
    if not v: return None
    return {"median": round(median(v), 2), "p90": round(v[min(len(v) - 1, int(len(v) * 0.9))], 2), "n": len(v)}

def deviations(cur, base, factor=2.0, min_samples=30):
    """cur: {key: value (moving average)}, base: {key: {median,p90,n}} -> list of deviations."""
    out = []
    for k, b in base.items():
        if b["n"] < min_samples or not _num(cur.get(k)): continue
        c, m = cur[k], b["median"]
        if k in HIGHER and c > m * factor and c - m > HIGHER[k]:
            out.append(dict(key=k, current=round(c, 2), baseline=m, ratio=round(c / m, 1) if m else None))
        elif k in LOWER and c < m / factor and m - c > LOWER[k]:
            out.append(dict(key=k, current=round(c, 2), baseline=m, ratio=round(m / c, 1) if c else None))
    return out

def effective_statuses(rows, base, factor=2.0, min_samples=30, w=3):
    """rows: [(status, metrics)] newest first -> [(effective_status, deviations)].
    An 'ok' result becomes 'degraded' when its moving average is outside the learned baseline."""
    out = []
    for i, (st, _m) in enumerate(rows):
        if st == "failed" or st in NEUTRAL or not base: out.append((st, [])); continue
        cur = {}
        for k in base:
            ma = moving_avg([r[1].get(k) for r in rows[i:i + w]], w)
            if ma is not None: cur[k] = ma
        d = deviations(cur, base, factor, min_samples)
        out.append(("degraded", d) if d else (st, []))
    return out
