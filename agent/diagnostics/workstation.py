import os, platform, tempfile, time
import psutil
from .common import *
MODULE = "workstation"

def run(cfg, ctx):
    thr, m = cfg["thresholds"], {}
    try:
        d0, n0 = psutil.disk_io_counters(), psutil.net_io_counters(); t0 = time.perf_counter()
        m["cpu"] = psutil.cpu_percent(interval=1); dt = time.perf_counter() - t0
        d1, n1 = psutil.disk_io_counters(), psutil.net_io_counters()
        if d0 and d1: m["disk_read_mbps"], m["disk_write_mbps"] = round((d1.read_bytes - d0.read_bytes) / 1e6 / dt, 2), round((d1.write_bytes - d0.write_bytes) / 1e6 / dt, 2)
        m["net_recv_kbps"], m["net_sent_kbps"] = round((n1.bytes_recv - n0.bytes_recv) / 1e3 / dt, 1), round((n1.bytes_sent - n0.bytes_sent) / 1e3 / dt, 1)
        m["net_errors"], m["net_drops"] = n1.errin + n1.errout, n1.dropin + n1.dropout
        m["mem"] = psutil.virtual_memory().percent
        du = psutil.disk_usage(os.path.abspath(os.sep)); m["disk_used"], m["disk_free_gb"] = du.percent, round(du.free / 1e9, 1)
        m["os"] = f"{platform.system()} {platform.release()} {platform.version()}"[:120]
    except Exception as e:
        return [result(MODULE, "self", "failed", m, error=f"could not read system counters: {e}")]
    bad = []
    if m["cpu"] > thr["cpu_pct"]: bad.append(f"CPU {m['cpu']}% > {thr['cpu_pct']}%")
    if m["mem"] > thr["mem_pct"]: bad.append(f"memory {m['mem']}% > {thr['mem_pct']}%")
    if m["disk_free_gb"] < thr["disk_free_gb"]: bad.append(f"free disk {m['disk_free_gb']} GB < {thr['disk_free_gb']} GB")
    return [result(MODULE, "self", "degraded" if bad else "ok", m, notes=bad)]

def disk_benchmark(size_mb=8):
    """On-demand local disk speed test (Stage 3 one-click). Writes one temp file in the OS temp dir, then deletes it."""
    block, path = os.urandom(1024 * 1024), None
    try:
        fd, path = tempfile.mkstemp(prefix="pulsecheck_", suffix=".tmp"); t0 = time.perf_counter()
        with os.fdopen(fd, "wb") as f:
            for _ in range(size_mb): f.write(block)
            f.flush(); os.fsync(f.fileno())
        w = size_mb / (time.perf_counter() - t0); t1 = time.perf_counter()
        with open(path, "rb") as f:
            while f.read(1024 * 1024): pass
        return dict(write_mbps=round(w, 1), read_mbps=round(size_mb / (time.perf_counter() - t1), 1), note="read may be cached")
    finally:
        if path and os.path.exists(path): os.remove(path)
