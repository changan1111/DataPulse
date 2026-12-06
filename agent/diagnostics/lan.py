from .common import *
MODULE = "lan"

def _eval(m, thr):
    bad = []
    if m.get("loss_pct") is not None and m["loss_pct"] > thr["loss_pct"]: bad.append(f"packet loss {m['loss_pct']}% > {thr['loss_pct']}%")
    if m.get("latency_ms") is not None and m["latency_ms"] > thr["ping_ms"]: bad.append(f"latency {m['latency_ms']} ms > {thr['ping_ms']} ms")
    return ("degraded", "; ".join(bad)) if bad else ("ok", None)

def run(cfg, ctx):
    lan, thr, out = cfg["lan"], cfg["thresholds"], []
    gw = lan.get("gateway") or default_gateway()
    if not gw:
        out.append(result(MODULE, "gateway", "unverified", error="no default gateway found", notes=["Workstation may have no network connection."]))
    else:
        p = ping(gw)
        if p["available"] and p["loss_pct"] < 100:
            m = dict(address=gw, latency_ms=p["avg_ms"], loss_pct=p["loss_pct"], method="icmp")
            st, why = _eval(m, thr); out.append(result(MODULE, "gateway", st, m, notes=[why] if why else []))
        else:
            # A failed ping alone is NOT proof of failure (ICMP is often blocked) - try common TCP ports.
            for port in (443, 80, 53, 22):
                t = tcp_probe(gw, port, 1.5)
                if t["ok"]:
                    m = dict(address=gw, latency_ms=t["connect_ms"], loss_pct=None, method=f"tcp/{port}")
                    st, why = _eval(m, thr)
                    out.append(result(MODULE, "gateway", st, m, notes=["Ping blocked or lost; measured via TCP connect."] + ([why] if why else []))); break
            else:
                out.append(result(MODULE, "gateway", "unverified", dict(address=gw, method="none"),
                    error="gateway answered neither ping nor common TCP ports",
                    notes=["ICMP may be blocked, so this is NOT proof the gateway is down."]))
    for spec in lan.get("servers", []):
        host, _, port = spec.partition(":")
        if port.isdigit():
            t = tcp_probe(host, int(port), 3)
            m = dict(address=spec, latency_ms=t["connect_ms"], method=f"tcp/{port}", timeout=t["timeout"])
            if not t["ok"]: out.append(result(MODULE, spec, "failed", m, error=t["error"]))
            else: st, why = _eval(m, thr); out.append(result(MODULE, spec, st, m, notes=[why] if why else []))
        else:
            p = ping(host)
            if p["available"] and p["loss_pct"] < 100:
                m = dict(address=spec, latency_ms=p["avg_ms"], loss_pct=p["loss_pct"], method="icmp"); st, why = _eval(m, thr)
                out.append(result(MODULE, spec, st, m, notes=[why] if why else []))
            else: out.append(result(MODULE, spec, "unverified", dict(address=spec, method="icmp"), error="no ping reply",
                                    notes=["Add :port in LAN_SERVERS for a TCP check; ICMP may be blocked."]))
    return out
