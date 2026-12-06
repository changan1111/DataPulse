"""NAS diagnostics. Safeguards: non-recursive, capped listing; only touches the admin-configured test
directory; deletes ONLY the single file this test created (pulsecheck_*.tmp); read-only mode never writes;
read-only mode reads only a pre-provisioned file, never newsroom media."""
import os, time
from .common import *
MODULE, CHUNK, MAX_LIST, MAX_READ_MB = "nas", 1024 * 1024, 500, 64
READFILE = "pulsecheck_readtest.bin"

def safe_testdir(root, test_dir):
    parts = (test_dir or "").replace("\\", "/").split("/")
    if not test_dir or os.path.isabs(test_dir) or ".." in parts: raise ValueError("unsafe NAS test directory setting")
    td = os.path.join(root, test_dir)
    if not os.path.realpath(td).startswith(os.path.realpath(root)): raise ValueError("test directory resolves outside the share")
    return td

def _list(root):
    t0 = time.perf_counter(); n = 0
    with os.scandir(root) as it:
        for _ in it:
            n += 1
            if n >= MAX_LIST: break
    return ms(t0), n

def _stat(p): t0 = time.perf_counter(); os.stat(p); return ms(t0)

def _read(p, cap_mb=MAX_READ_MB):
    t0 = time.perf_counter(); f = open(p, "rb"); open_ms = ms(t0); total = 0
    try:
        t1 = time.perf_counter()
        while total < cap_mb * CHUNK:
            b = f.read(CHUNK)
            if not b: break
            total += len(b)
    finally: f.close()
    dt = time.perf_counter() - t1
    return open_ms, (round(total / 1e6 / dt, 1) if dt > 0 and total >= 256 * 1024 else None), total

def _write_readback(td, size_mb, tag):
    path = os.path.join(td, f"pulsecheck_{tag}_{int(time.time())}.tmp")
    block = os.urandom(CHUNK); created = False
    try:
        t0 = time.perf_counter()
        with open(path, "xb") as f:
            created = True
            for _ in range(size_mb): f.write(block)
            f.flush(); os.fsync(f.fileno())
        dt = time.perf_counter() - t0
        w = round(size_mb * CHUNK / 1e6 / dt, 1) if dt > 0 else None
        o, r, _ = _read(path, size_mb)
        return w, o, r
    finally:
        base = os.path.basename(path)
        if created and base.startswith("pulsecheck_") and base.endswith(".tmp"):
            try: os.remove(path)
            except OSError: pass

def run_one(n, thr, ctx):
    name, m, notes, err = n["name"], {}, [], None
    tcp = tcp_probe(n["host"], n["port"], 3)
    m.update(host=n["host"], host_reachable=tcp["ok"], tcp_connect_ms=tcp["connect_ms"], timeout=tcp["timeout"])
    root = n["path_windows"] if ctx["os_name"].startswith("Windows") else n["path_macos"]
    try: mounted = bool(root) and run_with_timeout(os.path.isdir, 5, root)
    except TimeoutError: mounted = False; err = "share path check hung (possible NAS stall)"; m["timeout"] = True
    if not err and not mounted:
        if not tcp["ok"]: return result(MODULE, name, "failed", m, error=f"NAS port {n['port']} unreachable: {tcp['error']}")
        return result(MODULE, name, "skipped", m, error="share path not configured or not mounted on this workstation",
                      notes=["Host is reachable but file tests could not run here."])
    step = ""
    try:
        if not err:
            step = "directory listing"; m["list_ms"], m["list_entries"] = run_with_timeout(_list, 15, root)
            td = safe_testdir(root, n["test_dir"])
            if not run_with_timeout(os.path.isdir, 5, td):
                m["io_tested"] = False; notes.append(f"Test directory '{n['test_dir']}' does not exist; ask an admin to create it. File I/O tests did NOT run.")
            else:
                step = "metadata lookup"; m["stat_ms"] = run_with_timeout(_stat, 10, td)
                rf = os.path.join(td, READFILE); m["io_tested"] = True
                if n["read_only"]:
                    m["mode"] = "read-only"
                    if run_with_timeout(os.path.isfile, 5, rf):
                        step = "read test"; m["open_ms"], m["read_mbps"], _ = run_with_timeout(_read, 30, rf)
                    else: m["io_tested"] = False; notes.append(f"Read-only mode: place a test file named {READFILE} in the test directory to measure read speed.")
                else:
                    m["mode"] = "read-write"; size = max(1, min(int(n["test_size_mb"]), 256)); m["test_size_mb"] = size
                    step = "write/read test"; m["write_mbps"], m["open_ms"], m["read_mbps"] = run_with_timeout(_write_readback, 30 + size, td, size, ctx["device_id"][:8])
                    notes.append("Read-back follows a write, so the OS cache may inflate read speed.")
                if m.get("read_mbps") is None and m.get("io_tested"): notes.append("Test file too small for a reliable speed figure.")
    except TimeoutError as e: err = f"{step}: {e}"; m["timeout"] = True
    except (OSError, ValueError) as e: err = f"{step}: {e}"
    if err: return result(MODULE, name, "failed", m, error=err, notes=notes)
    bad = []
    for key, lim, lo in (("read_mbps", thr["nas_read_mbps"], True), ("write_mbps", thr["nas_write_mbps"], True),
                         ("list_ms", thr["nas_list_ms"], False), ("stat_ms", thr["nas_stat_ms"], False),
                         ("tcp_connect_ms", thr.get("nas_connect_ms", 100), False)):
        v = m.get(key)
        if v is not None and ((v < lim) if lo else (v > lim)): bad.append(f"{key}={v} vs limit {lim}")
    if not tcp["ok"]: bad.append("TCP port check failed although file access worked")
    return result(MODULE, name, "degraded" if bad else "ok", m, notes=notes + bad)

def run(cfg, ctx):
    if not cfg.get("nas"): return []
    return [run_one(n, cfg["thresholds"], ctx) for n in cfg["nas"]]
