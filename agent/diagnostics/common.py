"""Shared helpers. Only fixed, approved operations live here - no arbitrary command execution."""
import re, socket, ssl, subprocess, platform, threading, time
from datetime import datetime, timezone
from urllib.parse import urlsplit

STATUSES = ("ok", "degraded", "failed", "skipped", "unverified")

def result(module, target, status, metrics=None, error=None, notes=None):
    return dict(module=module, target=target, status=status, metrics=metrics or {}, error=error,
                notes=notes or [], ts=datetime.now(timezone.utc).isoformat())

def ms(t0): return round((time.perf_counter() - t0) * 1000, 1)

def run_with_timeout(fn, timeout, *a):
    """Run fn in a daemon thread so a hung SMB/NFS call cannot freeze the agent."""
    box = {}
    def w():
        try: box["v"] = fn(*a)
        except BaseException as e: box["e"] = e
    t = threading.Thread(target=w, daemon=True); t.start(); t.join(timeout)
    if t.is_alive(): raise TimeoutError(f"no answer within {timeout}s (call hung)")
    if "e" in box: raise box["e"]
    return box["v"]

def tcp_probe(host, port, timeout=3.0):
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout): return dict(ok=True, connect_ms=ms(t0), timeout=False, error=None)
    except socket.timeout: return dict(ok=False, connect_ms=None, timeout=True, error=f"timeout after {timeout}s")
    except OSError as e: return dict(ok=False, connect_ms=None, timeout=False, error=str(e))

def dns_probe(host, timeout=None):
    t0 = time.perf_counter()
    try: socket.getaddrinfo(host, None); return dict(ok=True, dns_ms=ms(t0), error=None)
    except OSError as e: return dict(ok=False, dns_ms=None, error=str(e))

def http_probe(url, timeout=10, headers=None):
    """Staged HTTP(S) GET (no redirects followed): DNS, connect, TLS, time-to-first-byte, total."""
    u = urlsplit(url)
    out = dict(ok=False, status_code=None, dns_ms=None, connect_ms=None, tls_ms=None, ttfb_ms=None,
               total_ms=None, timeout=False, error=None, error_kind=None)
    if u.scheme not in ("http", "https") or not u.hostname:
        out.update(error="invalid URL in configuration", error_kind="config"); return out
    port = u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    t_all, stage, sock = time.perf_counter(), "dns", None
    try:
        t = time.perf_counter(); infos = socket.getaddrinfo(u.hostname, port, type=socket.SOCK_STREAM); out["dns_ms"] = ms(t)
        stage = "connect"; fam, _, _, _, addr = infos[0]
        sock = socket.socket(fam, socket.SOCK_STREAM); sock.settimeout(timeout)
        t = time.perf_counter(); sock.connect(addr); out["connect_ms"] = ms(t)
        if u.scheme == "https":
            stage = "tls"; t = time.perf_counter()
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=u.hostname); out["tls_ms"] = ms(t)
        stage = "http"
        extra = "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
        req = f"GET {path} HTTP/1.1\r\nHost: {u.netloc}\r\nUser-Agent: PulseCheck/0.2\r\nAccept: */*\r\nConnection: close\r\n{extra}\r\n"
        t = time.perf_counter(); sock.sendall(req.encode()); buf = sock.recv(4096); out["ttfb_ms"] = ms(t)
        while b"\r\n" not in buf and len(buf) < 8192:
            more = sock.recv(4096)
            if not more: break
            buf += more
        m = re.match(rb"HTTP/\d\.\d (\d{3})", buf)
        if not m: raise ValueError("response was not valid HTTP")
        out["status_code"] = int(m.group(1)); got = len(buf)
        while got < 65536:
            if time.perf_counter() - t_all > timeout: raise socket.timeout()
            b = sock.recv(8192)
            if not b: break
            got += len(b)
        out["ok"] = True
    except socket.timeout: out.update(timeout=True, error=f"timeout during {stage} (limit {timeout}s)", error_kind=stage)
    except socket.gaierror as e: out.update(error=f"DNS lookup failed: {e}", error_kind="dns")
    except ssl.SSLError as e: out.update(error=f"TLS error: {e}", error_kind="tls")
    except (OSError, ValueError) as e: out.update(error=f"{stage} error: {e}", error_kind=stage)
    finally:
        if sock:
            try: sock.close()
            except OSError: pass
        out["total_ms"] = ms(t_all)
    return out

# ---- ping via the OS ping tool (no admin rights needed) ----
_HOST_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-:_]*$")

def parse_ping(text):
    loss = re.search(r"(\d+(?:\.\d+)?)%\s*(?:packet\s*)?loss", text, re.I)
    avg = re.search(r"Average\s*=\s*(\d+)\s*ms", text) or re.search(r"=\s*[\d.]+/([\d.]+)/[\d.]+", text)
    return (float(loss.group(1)) if loss else None, float(avg.group(1)) if avg else None)

def ping(host, count=4):
    if not _HOST_OK.match(host): return dict(available=False, loss_pct=None, avg_ms=None, error="invalid host")
    sysname = platform.system()
    if sysname == "Windows": cmd = ["ping", "-n", str(count), "-w", "1000", host]
    elif sysname == "Darwin": cmd = ["ping", "-c", str(count), "-W", "1000", host]
    else: cmd = ["ping", "-c", str(count), "-W", "1", host]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=count * 2 + 5)
    except (OSError, subprocess.TimeoutExpired) as e:
        return dict(available=False, loss_pct=None, avg_ms=None, error=str(e))
    loss, avg = parse_ping(p.stdout)
    return dict(available=loss is not None, loss_pct=loss, avg_ms=avg, error=None if loss is not None else "unparseable ping output")

# ---- default gateway ----
def parse_gateway(text, sysname):
    if sysname == "Darwin":
        m = re.search(r"gateway:\s*(\S+)", text); return m.group(1) if m else None
    if sysname == "Windows":
        best = None
        for line in text.splitlines():
            p = line.split()
            if len(p) >= 5 and p[0] == "0.0.0.0" and p[1] == "0.0.0.0" and re.match(r"\d+\.\d+\.\d+\.\d+$", p[2]):
                if best is None or int(p[4]) < best[0]: best = (int(p[4]), p[2])
        return best[1] if best else None
    m = re.search(r"default via (\S+)", text); return m.group(1) if m else None

def default_gateway():
    s = platform.system()
    cmd = {"Darwin": ["route", "-n", "get", "default"], "Windows": ["route", "print", "-4", "0.0.0.0"]}.get(s, ["ip", "route", "show", "default"])
    try: return parse_gateway(subprocess.run(cmd, capture_output=True, text=True, timeout=8).stdout, s)
    except (OSError, subprocess.TimeoutExpired): return None

def route_info(host, max_hops=8):
    """On-demand traceroute (used by the one-click diagnostic in Stage 3), not scheduled."""
    if not _HOST_OK.match(host): return None
    s = platform.system()
    cmd = ["tracert", "-d", "-h", str(max_hops), "-w", "1000", host] if s == "Windows" else ["traceroute", "-n", "-m", str(max_hops), "-w", "1", host]
    try: return subprocess.run(cmd, capture_output=True, text=True, timeout=max_hops * 4 + 10).stdout
    except (OSError, subprocess.TimeoutExpired): return None
