import os, shutil, subprocess, sys, uvicorn
sys.path.insert(0, os.path.dirname(__file__))
from urllib.parse import urlsplit
from app.config import settings

def ensure_cert():
    """Create a self-signed LAN certificate automatically when TLS is configured but missing (needs openssl)."""
    if not settings.tls_cert or not settings.tls_key or os.path.exists(settings.tls_cert): return
    exe = shutil.which("openssl")
    if not exe: print("NOTE: openssl not found; cannot create a certificate automatically."); return
    host = urlsplit(settings.public_url).hostname if settings.public_url else "localhost"
    san = ("IP:" if host.replace(".", "").isdigit() else "DNS:") + host + ",DNS:localhost"
    os.makedirs(os.path.dirname(os.path.abspath(settings.tls_cert)), exist_ok=True)
    subprocess.run([exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "825", "-keyout", settings.tls_key, "-out", settings.tls_cert,
                    "-subj", f"/CN={host}", "-addext", f"subjectAltName={san}"], check=True, capture_output=True)
    try: os.chmod(settings.tls_key, 0o600)
    except OSError: pass
    print(f"Created self-signed certificate for {host}: {settings.tls_cert}")

os.makedirs("data", exist_ok=True)
ensure_cert()
kw = {}
if settings.tls_cert and os.path.exists(settings.tls_cert) and os.path.exists(settings.tls_key):
    kw = dict(ssl_certfile=settings.tls_cert, ssl_keyfile=settings.tls_key)
else:
    print("WARNING: no TLS certificate - serving plain HTTP. Agents/tokens are NOT encrypted. Install openssl or provide a certificate.")
def start_local_probe():
    """One-machine install: this server tests NAS / Blaze / network / internet itself using the same diagnostic engine."""
    if os.environ.get("PULSECHECK_LOCAL_PROBE", "true").lower() == "false": return
    import socket, threading, time
    from pathlib import Path
    def go():
        import urllib3; urllib3.disable_warnings()
        root = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(root / "agent"))
        import agent as A
        for _ in range(90):
            try: socket.create_connection(("127.0.0.1", settings.port), 1).close(); break
            except OSError: time.sleep(1)
        state = root / "data" / "local-probe"; state.mkdir(parents=True, exist_ok=True)
        a = A.Agent(("https" if kw else "http") + f"://127.0.0.1:{settings.port}", settings.enroll_key, verify=False, state=state)  # loopback only
        a.name = socket.gethostname() + " (central probe)"; a.role = "central"; a.run()
    threading.Thread(target=go, daemon=True).start()

start_local_probe()
uvicorn.run("app.main:app", host=settings.host, port=settings.port, **kw)
