"""Pure state logic (no DB). A component is never 'failed' from one transient result."""
from statistics import median

SCORED = ("ok", "degraded", "failed")

def device_state(statuses, n):
    """statuses: newest first. skipped/unverified never count as good or bad."""
    scored = [s for s in statuses if s in SCORED]
    if not scored: return statuses[0] if statuses else "unknown"
    if scored[0] == "ok": return "ok"
    w = scored[:n]
    if len(w) >= n and all(s == "failed" for s in w): return "failed"
    if len(w) >= n and all(s in ("degraded", "failed") for s in w): return "degraded"
    return "suspect"  # recent bad result, not yet sustained: shown, but not alerted

def aggregate(states):
    """states: {device_id: device_state} -> component summary."""
    counts = {}
    for s in states.values(): counts[s] = counts.get(s, 0) + 1
    total = len(states)
    scored = sum(counts.get(k, 0) for k in ("ok", "degraded", "failed", "suspect"))
    if total == 0: state = "not_measured"
    elif scored == 0: state = "unverified" if counts.get("unverified") else "skipped"
    elif counts.get("failed", 0) == scored: state = "failed"
    elif counts.get("failed", 0) or counts.get("degraded", 0): state = "degraded"
    elif counts.get("suspect", 0): state = "watch"
    else: state = "ok"
    affected = counts.get("failed", 0) + counts.get("degraded", 0)
    return dict(state=state, reporting=total, affected=affected, counts=counts)

def medians(metric_dicts):
    keys = {k for m in metric_dicts for k, v in m.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}
    return {k: round(median([m[k] for m in metric_dicts if isinstance(m.get(k), (int, float)) and not isinstance(m.get(k), bool)]), 2) for k in sorted(keys)}
