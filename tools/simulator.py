"""SIMULATED newsroom for demos and load tests. Every device is named SIM-* and is rejected by any server that does not
have PULSECHECK_ALLOW_SIMULATION=true. Run it ONLY against a separate test instance with its own database:
  PULSECHECK_ALLOW_SIMULATION=true PULSECHECK_DB_URL=sqlite:///./data/demo.db PULSECHECK_PORT=8450 PULSECHECK_LOCAL_PROBE=false INCIDENT_EVAL_SECONDS=5 python server/run.py
  python tools/simulator.py --url http://127.0.0.1:8450 --key <enroll key> --scenario nas_slowdown"""
import argparse, random, statistics, sys, time, uuid
from concurrent.futures import ThreadPoolExecutor

SCENARIOS = ("healthy", "nas_slowdown", "blaze_slowdown", "internet_outage", "single_workstation", "segment_issue", "recovery")
NAME, IP = "SIM-ED-{:02d}", "10.0.{seg}.{host}"

def segment(i, n): return 1 if i < (n + 1) // 2 else 2

def _r(module, target, status, metrics, notes=(), error=None):
    return dict(module=module, target=target, status=status, metrics=metrics, notes=list(notes), error=error)

def device_cycle(scenario, i, n, bad, rng):
    """One monitoring cycle of one simulated workstation: (heartbeat_metrics, results). `bad` = problem currently active."""
    j = lambda v, p=0.1: round(v * (1 + rng.uniform(-p, p)), 1)
    nas = dict(host_reachable=True, tcp_connect_ms=j(3), list_ms=j(40), stat_ms=j(10), open_ms=j(10), read_mbps=j(120), io_tested=True, mode="read-only")
    blaze = dict(status_code=200, dns_ms=j(2), connect_ms=j(5), ttfb_ms=j(120), total_ms=j(140))
    inet_ok, cpu, mem = True, j(15, 0.5), j(40, 0.2)
    nas_notes, blaze_notes = [], []
    if bad:
        if scenario in ("nas_slowdown", "recovery"): nas.update(list_ms=j(900), stat_ms=j(260), read_mbps=j(15))
        elif scenario == "blaze_slowdown": blaze.update(ttfb_ms=j(6000), total_ms=j(6150))
        elif scenario == "internet_outage": inet_ok = False
        elif scenario == "single_workstation" and i == 0: cpu, mem = j(98, 0.02), j(93, 0.02); nas.update(list_ms=j(700), read_mbps=j(20))
        elif scenario == "segment_issue" and segment(i, n) == 2:
            nas.update(tcp_connect_ms=j(400), list_ms=j(800), read_mbps=j(20)); blaze.update(connect_ms=j(900), total_ms=j(3600))
    if nas["read_mbps"] < 50: nas_notes.append(f"read_mbps={nas['read_mbps']} vs limit 50")
    if nas["list_ms"] > 500: nas_notes.append(f"list_ms={nas['list_ms']} vs limit 500")
    if nas["tcp_connect_ms"] > 100: nas_notes.append(f"tcp_connect_ms={nas['tcp_connect_ms']} vs limit 100")
    if blaze["total_ms"] > 3000:
        blaze_notes = [f"total_ms={blaze['total_ms']} vs limit 3000", f"ttfb_ms={blaze['ttfb_ms']} slow phase (application)" if blaze["ttfb_ms"] > blaze["connect_ms"] else f"connect_ms={blaze['connect_ms']} slow phase (network)"]
    ws_notes = [f"CPU {cpu}% > 90%"] if cpu > 90 else []
    inet = _r("internet", "internet", "ok", dict(dns_ms=j(30), https_total_ms=j(180), tests_passed=4, tests_total=4)) if inet_ok else \
           _r("internet", "internet", "failed", dict(dns_ms=None, https_total_ms=None, tests_passed=0, tests_total=4), ["Every DNS and HTTPS test failed."])
    res = [_r("lan", "gateway", "ok", dict(address="10.0.0.1", latency_ms=j(2), loss_pct=0.0, method="icmp")), inet,
           _r("nas", "Main NAS", "degraded" if nas_notes else "ok", nas, nas_notes),
           _r("blaze", "Blaze NRCS", "degraded" if blaze_notes else "ok", blaze, blaze_notes),
           _r("workstation", "self", "degraded" if ws_notes else "ok", dict(cpu=cpu, mem=mem, disk_free_gb=250.0), ws_notes)]
    return dict(cpu=cpu, mem=mem, disk_used=40.0, disk_free_gb=250.0, net_errors=0, net_drops=0), res

def is_bad(scenario, cycle, bad_from, bad_until):
    return scenario != "healthy" and cycle >= bad_from and (bad_until is None or cycle < bad_until)

def timeline_rows(scenario, n=10, before=20, during=15, start="2026-12-01T14:30:00+00:00", seed="s"):
    """Offline measurement rows (same shape as stored measurements) for samples and tests. SIMULATED."""
    from datetime import datetime, timedelta
    t0, rows = datetime.fromisoformat(start), []
    for c in range(before + during):
        ts = (t0 + timedelta(minutes=c)).isoformat()
        for i in range(n):
            _, res = device_cycle(scenario, i, n, c >= before, random.Random(f"{seed}-{i}-{c}"))
            rows += [dict(ts=ts, device=NAME.format(i + 1), cycle=c, **r) for r in res]
    return rows, (t0 + timedelta(minutes=before)).isoformat(), (t0 + timedelta(minutes=before + during - 1)).isoformat()

def run(args):
    import requests, urllib3; urllib3.disable_warnings()
    names = [NAME.format(i + 1) for i in range(args.devices)]
    ids = [str(uuid.uuid5(uuid.NAMESPACE_DNS, nm)) for nm in names]; tokens, lat, errs = {}, [], [0]
    verify = False if args.insecure else True
    def call(path, body, hdr=None):
        t = time.perf_counter()
        try:
            r = requests.post(args.url.rstrip("/") + path, json=body, headers=hdr or {}, timeout=15, verify=verify); ok = r.status_code == 200
        except requests.RequestException as e: ok, r = False, None; print("request error:", e)
        lat.append((time.perf_counter() - t) * 1000)
        if not ok: errs[0] += 1; print("FAILED", path, r.status_code if r is not None else "", r.text[:120] if r is not None else "")
        return r if ok else None
    print("*** SIMULATED DATA: SIM-* devices; use only against a test instance with PULSECHECK_ALLOW_SIMULATION=true ***")
    for i, nm in enumerate(names):
        r = call("/api/agent/register", dict(device_id=ids[i], name=nm, os="Simulated OS", ip=IP.format(seg=segment(i, args.devices), host=10 + i), agent_version="sim", enroll_key=args.key))
        if r is None: sys.exit("Registration failed; check --key and that the server allows simulation.")
        tokens[i] = r.json()["token"]
    def one(i, cycle):
        rng = random.Random(f"{args.seed}-{i}-{cycle}"); hb, res = device_cycle(args.scenario, i, args.devices, is_bad(args.scenario, cycle, args.bad_from, args.bad_until), rng)
        h = {"X-Device-Id": ids[i], "X-Device-Token": tokens[i]}
        call("/api/agent/heartbeat", dict(name=names[i], os="Simulated OS", ip=IP.format(seg=segment(i, args.devices), host=10 + i), agent_version="sim", metrics=hb), h)
        call("/api/agent/results", dict(results=res), h)
    with ThreadPoolExecutor(max_workers=min(args.devices, 50)) as ex:
        for c in range(args.cycles):
            t0 = time.time(); list(ex.map(lambda i: one(i, c), range(args.devices)))
            print(f"cycle {c + 1}/{args.cycles} {'PROBLEM ACTIVE' if is_bad(args.scenario, c, args.bad_from, args.bad_until) else 'normal'}")
            time.sleep(max(0, args.interval - (time.time() - t0)))
    lat.sort(); q = lambda p: lat[min(len(lat) - 1, int(len(lat) * p))]
    print(f"requests={len(lat)} errors={errs[0]} p50={q(.5):.0f}ms p95={q(.95):.0f}ms p99={q(.99):.0f}ms max={lat[-1]:.0f}ms")
    sys.exit(1 if errs[0] > max(1, len(lat) // 100) else 0)

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Simulated newsroom (demo + load test)")
    ap.add_argument("--url", required=True); ap.add_argument("--key", required=True); ap.add_argument("--scenario", choices=SCENARIOS, default="healthy")
    ap.add_argument("--devices", type=int, default=20); ap.add_argument("--cycles", type=int, default=20); ap.add_argument("--interval", type=float, default=2.0)
    ap.add_argument("--bad-from", type=int, default=5); ap.add_argument("--bad-until", type=int, default=None, help="cycle at which the problem ends (recovery)")
    ap.add_argument("--insecure", action="store_true", help="accept a self-signed certificate"); ap.add_argument("--seed", default="demo")
    a = ap.parse_args()
    if a.scenario == "recovery" and a.bad_until is None: a.bad_until = a.bad_from + 10
    run(a)
