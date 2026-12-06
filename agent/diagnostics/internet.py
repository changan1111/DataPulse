from statistics import median
from .common import *
MODULE = "internet"

def run(cfg, ctx):
    net, thr, out = cfg["internet"], cfg["thresholds"], []
    dns_ok = dns_all = http_ok = http_all = 0; dns_t, http_t, losses = [], [], []
    for h in net.get("dns_hosts", []):
        d = dns_probe(h); dns_all += 1
        if d["ok"]: dns_ok += 1; dns_t.append(d["dns_ms"])
        out.append(result(MODULE, f"dns:{h}", "ok" if d["ok"] and d["dns_ms"] <= thr["dns_ms"] else ("degraded" if d["ok"] else "failed"),
                          dict(dns_ms=d["dns_ms"]), error=d["error"]))
    for url in net.get("https_urls", []):
        r = http_probe(url, timeout=10); http_all += 1
        if r["ok"]: http_ok += 1; http_t.append(r["total_ms"])
        st = "failed" if not r["ok"] else ("degraded" if r["total_ms"] > thr["http_ms"] else "ok")
        out.append(result(MODULE, f"https:{url}", st, {k: r[k] for k in ("status_code", "dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "total_ms", "timeout")}, error=r["error"]))
    for h in net.get("ping_hosts", []):
        p = ping(h)
        if p["available"]:
            losses.append(p["loss_pct"])
            out.append(result(MODULE, f"ping:{h}", "degraded" if p["loss_pct"] > thr["loss_pct"] else "ok", dict(loss_pct=p["loss_pct"], latency_ms=p["avg_ms"])))
        else: out.append(result(MODULE, f"ping:{h}", "unverified", error=p["error"], notes=["ICMP may be blocked."]))
    tests = dns_all + http_all
    if not tests:
        return out + [result(MODULE, "internet", "skipped", error="no internet targets configured (INTERNET_DNS_HOSTS / INTERNET_HTTPS_URLS)")]
    m = dict(dns_ms=median(dns_t) if dns_t else None, https_total_ms=median(http_t) if http_t else None,
             loss_pct=max(losses) if losses else None, tests_passed=dns_ok + http_ok, tests_total=tests)
    if dns_ok + http_ok == 0: st, notes = "failed", ["Every DNS and HTTPS test failed."]
    elif dns_ok + http_ok < tests: st, notes = "degraded", [f"{tests - dns_ok - http_ok} of {tests} tests failed."]
    elif (m["https_total_ms"] or 0) > thr["http_ms"] or (m["dns_ms"] or 0) > thr["dns_ms"]: st, notes = "degraded", ["Responses slower than threshold."]
    else: st, notes = "ok", []
    if dns_all and dns_ok == 0 and http_ok: notes.append("HTTPS worked while DNS tests failed - check configured hosts.")
    return out + [result(MODULE, "internet", st, m, notes=notes)]
