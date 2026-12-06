import base64, os
from .common import *

def _auth_headers(auth):
    a = (auth or "none").lower()
    if a == "basic":
        u, p = os.environ.get("BLAZE_USERNAME", ""), os.environ.get("BLAZE_PASSWORD", "")
        if not u: return None, "BLAZE_AUTH=basic but BLAZE_USERNAME/PASSWORD are not set in this agent's agent.env"
        return {"Authorization": "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()}, None
    if a == "bearer":
        t = os.environ.get("BLAZE_TOKEN", "")
        if not t: return None, "BLAZE_AUTH=bearer but BLAZE_TOKEN is not set in this agent's agent.env"
        return {"Authorization": "Bearer " + t}, None
    return {}, None

def _check(module, name, url, expect, timeout, headers, thr):
    r = http_probe(url, timeout=timeout, headers=headers)
    m = {k: r[k] for k in ("status_code", "dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "total_ms", "timeout")}
    if not r["ok"]: return result(module, name, "failed", m, error=r["error"])
    if r["status_code"] != expect: return result(module, name, "failed", m, error=f"HTTP {r['status_code']}, expected {expect}")
    if r["total_ms"] > thr["app_ms"]:
        net = sum(r[k] or 0 for k in ("dns_ms", "connect_ms", "tls_ms")); app = r["ttfb_ms"] or 0
        phase = f"connect_ms={round(net, 1)} slow phase (network)" if net > app else f"ttfb_ms={app} slow phase (application)"
        return result(module, name, "degraded", m, notes=[f"total_ms={r['total_ms']} vs limit {thr['app_ms']}", phase])
    return result(module, name, "ok", m)

def run(cfg, ctx):
    thr, out = cfg["thresholds"], []
    b = cfg.get("blaze")
    if b:
        h, err = _auth_headers(b.get("auth"))
        url = b["base_url"].rstrip("/") + "/" + b["health_path"].lstrip("/")
        out.append(result("blaze", "Blaze NRCS", "skipped", error=err) if err else _check("blaze", "Blaze NRCS", url, b["expect_status"], b["timeout"], h, thr))
    for a in cfg.get("apps", []):
        out.append(_check("app", a["name"], a["url"], a["expect_status"], 10, {}, thr))
    return out
