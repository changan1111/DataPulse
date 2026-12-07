"""Storigen ON / OFF comparison (pure logic, no DB). The operator records every switch by hand (StorigenMark);
this module splits the Blaze and NAS measurements into ON and OFF periods and compares them.
Rules: the first `settle` seconds after every switch are kept apart ("settling"); failures/timeouts are counted as
failures, never averaged into the latency; a verdict needs `min_samples` steady samples in BOTH states."""
import math
from bisect import bisect_right
from datetime import datetime, timedelta, timezone
from html import escape as E
from statistics import median

PROBE_MODULES = ("blaze", "blazeapi", "nas")
# module -> [(metric, label, unit, higher_is_better, absolute floor a change must also exceed)]
SPECS = {"blaze": [("total_ms", "response time", "ms", False, 20)], "blazeapi": [("total_ms", "response time", "ms", False, 20)],
         "nas": [("tcp_connect_ms", "connection time", "ms", False, 20), ("list_ms", "folder listing", "ms", False, 40),
                 ("read_mbps", "read speed", "MB/s", True, 5), ("write_mbps", "write speed", "MB/s", True, 5)]}
GROUP = {"blaze": "Blaze", "blazeapi": "Blaze", "nas": "NAS"}
CAUTION = ("This measures how fast Blaze and the NAS answer PulseCheck's own test requests from one machine. It cannot see what each editor "
           "feels, or load inside Blaze or the NAS that does not affect these requests. Repeat ON/OFF at least twice at the same time of day before concluding.")

def aware(d): return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
def _num(v): return isinstance(v, (int, float)) and not isinstance(v, bool)
def pct(v, p):
    v = sorted(v); return v[max(0, math.ceil(p * len(v)) - 1)] if v else None
def plabel(mod, tg, metric=None):
    if mod == "blaze": return "Blaze home page"
    if mod == "blazeapi": return f"Blaze API ({tg})"
    return f"NAS '{tg}': " + next((s[1] for s in SPECS["nas"] if s[0] == metric), str(metric))
def fmt(v, unit): return "–" if v is None else (f"{v:.1f} {unit}" if unit != "ms" or v < 10 else f"{round(v)} {unit}")

def intervals(marks, start, end):
    """marks [(ts, 'on'|'off')] -> [{start, end, state}] clipped to [start, end]. Repeated same-state marks are merged; time before the first mark is unknown and left out."""
    seq = []
    for t, s in sorted((aware(t), s) for t, s in marks):
        if not seq or seq[-1][1] != s: seq.append((t, s))
    out = []
    for i, (t, s) in enumerate(seq):
        a, b = max(t, start), min(seq[i + 1][0] if i + 1 < len(seq) else end, end)
        if b > a: out.append(dict(start=a, end=b, state=s))
    return out

def state_at(marks, ts):
    last = None
    for t, s in sorted((aware(t), s) for t, s in marks):
        if t <= ts: last = s
    return last

def summarize(rows, spec):
    """rows: only failed rows and ok/degraded rows that carry spec's metric."""
    key, hib = spec[0], spec[3]
    vals = [r["metrics"][key] for r in rows if r["status"] != "failed" and _num(r["metrics"].get(key))]
    n, fail = len(rows), sum(1 for r in rows if r["status"] == "failed")
    med = lambda k: (round(median(x), 1) if (x := [r["metrics"][k] for r in rows if r["status"] != "failed" and _num(r["metrics"].get(k))]) else None)
    return dict(n=n, fail=fail, fail_pct=round(100 * fail / n, 1) if n else 0.0, degraded=sum(1 for r in rows if r["status"] == "degraded"),
                median=round(median(vals), 1) if vals else None, tail=round(pct(vals, .05 if hib else .95), 1) if vals else None,
                worst=round(min(vals) if hib else max(vals), 1) if vals else None, connect_median=med("connect_ms"), ttfb_median=med("ttfb_ms"))

def worse(a, b, spec):
    """Is state-summary a clearly worse than b? (higher_is_better metrics: lower is worse)"""
    hib, fl = spec[3], spec[4]
    if a["median"] is None or b["median"] is None: return a["fail_pct"] - b["fail_pct"] > 2
    if hib: m, t = a["median"] < b["median"] / 1.3 and b["median"] - a["median"] > fl, a["tail"] < b["tail"] / 1.5 and b["tail"] - a["tail"] > fl * 2
    else: m, t = a["median"] > b["median"] * 1.3 and a["median"] - b["median"] > fl, a["tail"] > b["tail"] * 1.5 and a["tail"] - b["tail"] > fl * 5
    return m or t or a["fail_pct"] - b["fail_pct"] > 2

def verdict(on, off, per_on, min_samples, spec):
    u, tn = spec[2], "lowest 5%" if spec[3] else "95th percentile"
    if on["n"] < min_samples or off["n"] < min_samples:
        return dict(code="not_enough_data", text=f"Not enough data yet: {on['n']} ON and {off['n']} OFF steady samples (need {min_samples} in each).")
    if worse(on, off, spec):
        k = [worse(p, off, spec) for p in per_on if p["n"] >= max(5, min_samples // 3)]
        if len(k) > 1 and not all(k):
            return dict(code="mixed", text=f"ON was worse overall, but only in {sum(k)} of {len(k)} ON periods. Likely other load at those times: repeat the test.")
        return dict(code="on_slower", text=f"Storigen ON was worse: median {fmt(on['median'], u)} vs {fmt(off['median'], u)} OFF, {tn} {fmt(on['tail'], u)} vs {fmt(off['tail'], u)}, failures {on['fail_pct']}% vs {off['fail_pct']}%.")
    if worse(off, on, spec):
        return dict(code="on_faster", text=f"It was worse with Storigen OFF (median {fmt(off['median'], u)} vs {fmt(on['median'], u)} ON): Storigen is not the cause of the problem here.")
    return dict(code="no_difference", text=f"No meaningful difference: median {fmt(on['median'], u)} ON vs {fmt(off['median'], u)} OFF, {tn} {fmt(on['tail'], u)} vs {fmt(off['tail'], u)}.")

def _recovery(curve, off, spec):
    """After switching OFF: how many minutes until the check is at its steady OFF level?"""
    lvl, hib, fl = off.get("median"), spec[3], spec[4]
    if lvl is None or not any(c is not None for c in curve): return None
    for m, c in enumerate(curve):
        if c is not None and (c >= lvl / 1.25 - fl if hib else c <= lvl * 1.25 + fl):
            return (f"After a switch to OFF it was already at its steady OFF level (~{fmt(lvl, spec[2])}) in minute {m + 1}." if m == 0
                    else f"After a switch to OFF it reached its steady OFF level (~{fmt(lvl, spec[2])}) after about {m + 1} minutes.")
    return "After a switch to OFF it did not reach its steady OFF level within 10 minutes."

def build_report(marks, rows, start, end, settle=120, min_samples=30):
    """rows: [{ts, device, module, target, status, metrics}] (Blaze and NAS checks only). Times in the result are ISO strings."""
    start, end = aware(start), aware(end)
    ivs = intervals(marks, start, end); starts = [i["start"] for i in ivs]
    G, REC, slow = {}, {}, []
    for r in sorted(rows, key=lambda x: x["ts"]):
        if r["status"] not in ("ok", "degraded", "failed") or r["module"] not in SPECS: continue
        ts = aware(r["ts"]); i = bisect_right(starts, ts) - 1
        if i < 0 or ts >= ivs[i]["end"]: continue
        iv, st = ivs[i], ivs[i]["state"]; since = (ts - iv["start"]).total_seconds()
        for spec in SPECS[r["module"]]:
            v = r["metrics"].get(spec[0])
            if r["status"] != "failed" and not _num(v): continue            # this check did not measure that metric (e.g. NAS read-only mode has no write speed)
            k = (r["module"], r["target"], spec[0]); g = G.setdefault(k, dict(on=[], off=[], settle=[], per={}))
            if since < settle: g["settle"].append(r)
            else: g[st].append(r); g["per"].setdefault(i, []).append(r)
            if since < 600 and r["status"] != "failed": REC.setdefault((k, st), {}).setdefault(int(since // 60), []).append(v)
            if _num(v) and spec[2] == "ms" and not spec[3]: slow.append(dict(ts=ts.isoformat(), state=st, label=plabel(*k), ms=round(v), status=r["status"]))
    probes = []
    for k in sorted(G, key=lambda x: (GROUP[x[0]] != "Blaze", x)):
        spec = next(s for s in SPECS[k[0]] if s[0] == k[2]); g = G[k]
        on, off = summarize(g["on"], spec), summarize(g["off"], spec)
        per = [dict(start=ivs[i]["start"].isoformat(), end=ivs[i]["end"].isoformat(), state=ivs[i]["state"], **summarize(rs, spec)) for i, rs in sorted(g["per"].items())]
        v = verdict(on, off, [p for p in per if p["state"] == "on"], min_samples, spec)
        curves = {s: [(round(median(REC[(k, s)][m]), 1) if REC.get((k, s), {}).get(m) else None) for m in range(10)] for s in ("on", "off")}
        probes.append(dict(module=k[0], target=k[1], metric=k[2], group=GROUP[k[0]], label=plabel(*k), unit=spec[2], higher_is_better=spec[3], on=on, off=off,
                           settling=summarize(g["settle"], spec), per_interval=per, recovery=curves, verdict=v, recovery_text=_recovery(curves["off"], off, spec)))
    codes = [p["verdict"]["code"] for p in probes]; bad = [p["label"] for p in probes if p["verdict"]["code"] == "on_slower"]
    if not ivs: o = dict(code="no_marks", text="No ON/OFF switches recorded in this window yet. Use the toggle on the Storigen Test page.")
    elif {i["state"] for i in ivs} != {"on", "off"}: o = dict(code="one_state", text="Only one state (ON or OFF) was recorded: switch Storigen to the other state to compare.")
    elif not probes: o = dict(code="no_data", text="No Blaze or NAS measurements in the ON/OFF periods. Check that the checks are running (Application Health, NAS Performance).")
    elif bad: o = dict(code="on_slower", text="Storigen ON was worse on: " + ", ".join(bad) + ". Repeat to confirm.")
    elif "mixed" in codes: o = dict(code="mixed", text="Mixed result: see the checks marked 'mixed'. Repeat the test.")
    elif all(c == "not_enough_data" for c in codes): o = dict(code="not_enough_data", text="Not enough data yet in one or both states.")
    elif "no_difference" in codes or "on_faster" in codes: o = dict(code="no_difference", text="No measurable difference between Storigen ON and OFF: on this evidence Storigen is not what slows these checks.")
    else: o = dict(code="not_enough_data", text="Not enough data yet.")
    groups, notes = [], []
    for gname in ("Blaze", "NAS"):
        ps = [p for p in probes if p["group"] == gname]
        if not ps: continue
        c = [p["verdict"]["code"] for p in ps]; b = [p["label"] for p in ps if p["verdict"]["code"] == "on_slower"]
        gc, gt = (("on_slower", "Storigen ON was worse on: " + ", ".join(b) + ".") if b else ("mixed", "Mixed: worse in some ON periods only. Repeat.") if "mixed" in c
                  else ("not_enough_data", "Not enough data yet.") if all(x == "not_enough_data" for x in c) else ("no_difference", "No meaningful difference between ON and OFF."))
        groups.append(dict(group=gname, code=gc, text=gt))
    if ivs and not any(p["group"] == "NAS" for p in probes): notes.append("No NAS measurements in this window, so the NAS is not compared (is a NAS configured in .env, and does the probe machine reach it?).")
    slow.sort(key=lambda x: -x["ms"])
    return dict(window=dict(start=start.isoformat(), end=end.isoformat()), settle_seconds=settle, min_samples=min_samples, caution=CAUTION, overall=o, groups=groups, notes=notes,
                intervals=[dict(start=i["start"].isoformat(), end=i["end"].isoformat(), state=i["state"], minutes=round((i["end"] - i["start"]).total_seconds() / 60, 1)) for i in ivs],
                probes=probes, slowest=slow[:8])

# ---------------- HTML (fragment for the dashboard, or a standalone page to send) ----------------
def _t(iso): return datetime.fromisoformat(iso).astimezone().strftime("%d %b %H:%M:%S")
def _head(p, extra): return "<tr><th></th><th>Samples</th><th>Median</th><th>" + ("Lowest 5%" if p["higher_is_better"] else "95th pct") + "</th><th>" + ("Lowest" if p["higher_is_better"] else "Slowest") + "</th><th>Failures</th>" + ("<th>Connect</th><th>Wait for answer</th>" if extra else "") + "</tr>"
def _row(lbl, s, p, extra):
    u = p["unit"]; return (f"<tr><td>{E(lbl)}</td><td>{s['n']}</td><td>{fmt(s['median'], u)}</td><td>{fmt(s['tail'], u)}</td><td>{fmt(s['worst'], u)}</td><td>{s['fail']} ({s['fail_pct']}%)</td>"
                           + (f"<td>{fmt(s['connect_median'], 'ms')}</td><td>{fmt(s['ttfb_median'], 'ms')}</td>" if extra else "") + "</tr>")
CODE_COLOR = dict(on_slower="var(--bad)", mixed="var(--warn)", no_difference="var(--ok)", on_faster="var(--ok)")

def render_fragment(rep):
    o = rep["overall"]; h = [f'<div class="card" style="margin-bottom:12px;border-left:4px solid {CODE_COLOR.get(o["code"], "var(--mu)")}"><b>{E(o["text"])}</b>'
        + "".join(f'<div style="margin-top:6px"><b>{E(g["group"])}:</b> <span style="color:{CODE_COLOR.get(g["code"], "var(--mu)")}">{E(g["text"])}</span></div>' for g in rep["groups"])
        + f'<div class="sm" style="margin-top:6px">Window {E(_t(rep["window"]["start"]))} to {E(_t(rep["window"]["end"]))} (server time). The first {rep["settle_seconds"] // 60} min after each switch are shown as "settling" and left out of the comparison.</div></div>']
    if rep["intervals"]:
        h.append('<div class="card" style="margin-bottom:12px"><b>Periods</b><div class="wrap"><table><tr><th>State</th><th>From</th><th>To</th><th>Minutes</th></tr>' +
                 "".join(f"<tr><td><b>Storigen {i['state'].upper()}</b></td><td>{E(_t(i['start']))}</td><td>{E(_t(i['end']))}</td><td>{i['minutes']}</td></tr>" for i in rep["intervals"]) + "</table></div></div>")
    last = None
    for p in rep["probes"]:
        if p["group"] != last: h.append(f'<h3 style="margin:16px 0 8px">{E(p["group"])}</h3>'); last = p["group"]
        ex = any(s["connect_median"] is not None for s in (p["on"], p["off"]))
        h.append(f'<div class="card" style="margin-bottom:12px"><b>{E(p["label"])}</b> <span class="sm">{E(p["verdict"]["code"].replace("_", " "))}</span><div style="margin:4px 0">{E(p["verdict"]["text"])}</div>'
                 f'<div class="wrap"><table>{_head(p, ex)}{_row("Storigen ON", p["on"], p, ex)}{_row("Storigen OFF", p["off"], p, ex)}{_row("Settling (excluded)", p["settling"], p, ex)}</table></div>')
        if p["per_interval"]:
            h.append('<div class="sm" style="margin-top:8px">Each period on its own</div><div class="wrap"><table>' + _head(p, ex) + "".join(_row(f"{i['state'].upper()} {_t(i['start'])}", i, p, ex) for i in p["per_interval"]) + "</table></div>")
        if p["recovery_text"]: h.append(f'<div class="sm" style="margin-top:8px">{E(p["recovery_text"])}</div>')
        cur = "".join(f"<tr><td>{s.upper()}</td>" + "".join(f"<td>{'–' if c is None else (round(c) if p['unit'] == 'ms' else round(c, 1))}</td>" for c in p["recovery"][s]) + "</tr>" for s in ("off", "on"))
        h.append(f'<div class="sm" style="margin-top:8px">Median ({E(p["unit"])}) in each of the first 10 minutes after a switch</div><div class="wrap"><table><tr><th>Switched to</th>' + "".join(f"<th>{m + 1}</th>" for m in range(10)) + f"</tr>{cur}</table></div></div>")
    if rep["slowest"]:
        h.append('<div class="card" style="margin-bottom:12px"><b>Slowest moments</b><div class="wrap"><table><tr><th>Time</th><th>Storigen</th><th>Check</th><th>Response</th></tr>' +
                 "".join(f"<tr><td>{E(_t(x['ts']))}</td><td>{x['state'].upper()}</td><td>{E(x['label'])}</td><td>{x['ms']} ms{' (failed)' if x['status'] == 'failed' else ''}</td></tr>" for x in rep["slowest"]) + "</table></div></div>")
    h += [f'<div class="note" style="margin-bottom:8px">{E(n)}</div>' for n in rep["notes"]]
    h.append(f'<div class="note">{E(rep["caution"])}</div>')
    return "".join(h)

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Storigen ON/OFF test report</title><style>
:root{--bg:#f5f6f8;--panel:#fff;--line:#d9dee7;--tx:#1b2331;--mu:#5a6578;--ok:#1f6b4a;--warn:#a8620a;--bad:#a63d2c}
@media(prefers-color-scheme:dark){:root{--bg:#12161d;--panel:#1a2029;--line:#2c3542;--tx:#e6eaf1;--mu:#97a1b3;--ok:#8fd4b0;--warn:#f0c070;--bad:#f0a894}}
body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif}main{max-width:980px;margin:0 auto;padding:20px 16px 48px}
.card,.note{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px}.note{color:var(--mu)}.sm{font-size:13px;color:var(--mu)}
table{width:100%;border-collapse:collapse}th,td{padding:7px 9px;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap}th{color:var(--mu);font-weight:500;font-size:12px}.wrap{overflow-x:auto}
@media print{body{background:#fff;color:#000}}</style></head><body><main><h1 style="font-size:22px">Storigen ON/OFF test report</h1>__BODY__</main></body></html>"""
def render_html(rep): return PAGE.replace("__BODY__", render_fragment(rep))
