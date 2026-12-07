"""One-click full diagnostic: runs every approved module once plus on-demand extras, reporting progress.
This is the ONLY job kind the agent accepts; nothing the server sends is ever executed as a command."""
from . import lan, internet, nas, apps, workstation
from .common import result, route_info, default_gateway

APPROVED_KINDS = {"full_diagnostic"}
WORST = ["failed", "degraded", "unverified", "skipped", "ok"]

def extras(cfg, ctx):
    out = []
    try:
        b = workstation.disk_benchmark(8)
        out.append(result("workstation", "disk_benchmark", "ok", dict(write_mbps=b["write_mbps"], read_mbps=b["read_mbps"]), notes=[b["note"]]))
    except Exception as e: out.append(result("workstation", "disk_benchmark", "failed", error=f"local disk test failed: {e}"))
    net = cfg.get("internet", {}); host = (net.get("ping_hosts") or net.get("dns_hosts") or [None])[0]
    if host:
        txt = route_info(host)
        if txt is None: out.append(result("internet", f"route:{host}", "unverified", error="traceroute tool unavailable or timed out"))
        else:
            hops = [l.strip() for l in txt.splitlines() if l.strip()[:1].isdigit()]
            out.append(result("internet", f"route:{host}", "ok", dict(hops=len(hops)), notes=[h[:200] for h in hops[:10]]))
    return out

STEPS = [("workstation", workstation.run), ("lan", lan.run), ("internet", internet.run), ("nas", nas.run), ("apps", apps.run), ("extras", extras)]
MODULE_FOR = {"apps": "app", "resources": "workstation", "blazeapi": "blazeapi"}

def worst(results):
    sts = [r["status"] for r in results]
    return next((w for w in WORST if w in sts), None)

def run_full(cfg, ctx, progress, upload):
    """progress(step, state, count, worst); upload(results). Every step's failure is reported, never swallowed."""
    for name, fn in STEPS:
        progress(name, "running", 0, None)
        try: res = fn(cfg, ctx)
        except Exception as e: res = [result("workstation" if name == "extras" else MODULE_FOR.get(name, name), "module", "failed", error=f"diagnostic step crashed: {e}")]
        if res: upload(res)
        progress(name, "done", len(res), worst(res))
