"""PulseCheck agent - Stage 1: identity, enrollment, heartbeat with real psutil metrics.
Runs as a normal user. No remote shell: the only server->agent data is configuration."""
import json, os, platform, socket, stat, sys, time, uuid, logging, threading
from collections import deque
from pathlib import Path
import psutil, requests
from dotenv import load_dotenv
sys.path.insert(0, str(Path(__file__).parent))
from diagnostics import lan, internet, nas, apps, workstation, full, blazeapi
from diagnostics.common import result

MODULES = {"lan": lan.run, "internet": internet.run, "nas": nas.run, "apps": apps.run, "resources": workstation.run, "blazeapi": blazeapi.run}

VERSION = "0.5.0"
log = logging.getLogger("pulsecheck-agent")

def state_dir() -> Path:
    base = os.environ.get("APPDATA") if os.name == "nt" else str(Path.home() / "Library/Application Support")
    p = Path(os.environ.get("PULSECHECK_AGENT_DIR", Path(base or Path.home()) / "PulseCheckAgent"))
    p.mkdir(parents=True, exist_ok=True); return p

def load_identity(d: Path) -> dict:
    f = d / "identity.json"
    if f.exists(): return json.loads(f.read_text())
    ident = {"device_id": str(uuid.uuid4()), "token": None}
    save_identity(d, ident); return ident

def save_identity(d: Path, ident: dict):
    f = d / "identity.json"; f.write_text(json.dumps(ident))
    try: os.chmod(f, stat.S_IRUSR | stat.S_IWUSR)  # token readable by this user only
    except OSError: pass

def local_ip(server_host: str) -> str:
    if server_host in ("127.0.0.1", "localhost", "::1"): server_host = "10.255.255.255"  # UDP connect sends nothing; just picks our LAN address
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect((server_host, 9)); ip = s.getsockname()[0]; s.close(); return ip
    except OSError: return ""

def collect_metrics() -> dict:
    """Every value is measured now. Anything unavailable is None, never invented."""
    m = dict(cpu=None, mem=None, disk_used=None, disk_free_gb=None, net_errors=None, net_drops=None)
    try: m["cpu"] = psutil.cpu_percent(interval=1)
    except Exception as e: log.warning("cpu: %s", e)
    try: m["mem"] = psutil.virtual_memory().percent
    except Exception as e: log.warning("mem: %s", e)
    try:
        du = psutil.disk_usage(os.path.abspath(os.sep))
        m["disk_used"], m["disk_free_gb"] = du.percent, round(du.free / 1e9, 1)
    except Exception as e: log.warning("disk: %s", e)
    try:
        n = psutil.net_io_counters(); m["net_errors"], m["net_drops"] = n.errin + n.errout, n.dropin + n.dropout
    except Exception as e: log.warning("net: %s", e)
    return m

class Agent:
    def __init__(self, server: str, enroll_key: str, verify=True, state: Path | None = None):
        self.server, self.enroll_key, self.verify = server.rstrip("/"), enroll_key, verify
        self.dir = state or state_dir(); self.ident = load_identity(self.dir)
        self.config = {"intervals": {"heartbeat": 30}}
        self.name = os.environ.get("PULSECHECK_NAME") or socket.gethostname(); self.role = os.environ.get("PULSECHECK_ROLE", "workstation"); self.os = f"{platform.system()} {platform.release()}"
        self.outbox, self.lock, self.stop = deque(maxlen=2000), threading.Lock(), threading.Event()

    def _module_loop(self, key, fn):
        while not self.stop.is_set():
            cfg = self.config.get("targets")
            if cfg:
                ctx = dict(device_id=self.ident["device_id"], os_name=self.os, role=self.role)
                try: res = fn(cfg, ctx)
                except Exception as e:  # never silent: a crashed module is reported as a failed result
                    log.exception("module %s crashed", key)
                    res = [result(full.MODULE_FOR.get(key, key), "module", "failed", error=f"diagnostic module crashed: {e}")]
                with self.lock:
                    if len(self.outbox) + len(res) > self.outbox.maxlen: log.warning("outbox full, dropping oldest results")
                    self.outbox.extend(res)
            self.stop.wait(max(5, self.config.get("intervals", {}).get(key, 60)))

    def _job_loop(self):
        """Poll for one-click diagnostics every few seconds (cheap) and run only approved kinds."""
        while not self.stop.is_set():
            self.stop.wait(3)
            if not self.ident["token"] or not self.config.get("targets"): continue
            try:
                r = requests.get(self.server + "/api/agent/jobs", headers=self._headers(), timeout=10, verify=self.verify)
                jobs = r.json().get("jobs", []) if r.status_code == 200 else []
            except Exception: continue
            for j in jobs: self._run_job(j)

    def _run_job(self, j):
        jid, rid, base = j["job_id"], j["run_id"], f"/api/agent/jobs/{j['job_id']}"
        if j.get("kind") not in full.APPROVED_KINDS:
            self._post(base + "/complete", dict(ok=False, error=f"unsupported job kind refused: {str(j.get('kind'))[:40]}")); return
        ctx = dict(device_id=self.ident["device_id"], os_name=self.os)
        try:
            full.run_full(self.config["targets"], ctx,
                lambda step, state, count, worst: self._post(base + "/progress", dict(step=step, state=state, count=count, worst=worst)),
                lambda res: self._post("/api/agent/results", dict(results=res[:100], run_id=rid)))
            self._post(base + "/complete", dict(ok=True))
        except Exception as e:
            log.exception("diagnostic job failed")
            try: self._post(base + "/complete", dict(ok=False, error=str(e)[:290]))
            except Exception: pass

    def flush(self):
        while True:
            with self.lock: batch = [self.outbox.popleft() for _ in range(min(100, len(self.outbox)))]
            if not batch: return
            try:
                r = self._post("/api/agent/results", {"results": batch}, tries=1)
                if r.status_code == 401: raise PermissionError("Token rejected - will re-enroll")
                r.raise_for_status()
            except PermissionError: raise
            except Exception as e:
                with self.lock: self.outbox.extendleft(reversed(batch))  # keep for retry
                raise ConnectionError(f"could not upload results: {e}")

    def _headers(self): return {"X-Device-Id": self.ident["device_id"], "X-Device-Token": self.ident["token"] or ""}

    def _post(self, path, body, tries=3):
        last = None
        for i in range(tries):
            try:
                r = requests.post(self.server + path, json=body, headers=self._headers(), timeout=10, verify=self.verify)
                if r.status_code < 500: return r
                last = f"HTTP {r.status_code}"
            except requests.RequestException as e: last = str(e)
            time.sleep(min(2 ** i, 10))
        raise ConnectionError(f"{path} failed after {tries} tries: {last}")

    def register(self):
        host = self.server.split("//")[-1].split(":")[0]
        r = self._post("/api/agent/register", dict(device_id=self.ident["device_id"], name=self.name, os=self.os,
                       ip=local_ip(host), agent_version=VERSION, role=self.role, enroll_key=self.enroll_key))
        if r.status_code != 200: raise PermissionError(f"Enrollment refused: {r.status_code} {r.text}")
        self.ident["token"] = r.json()["token"]; self.config = r.json()["config"]; save_identity(self.dir, self.ident)
        log.info("Enrolled as %s", self.ident["device_id"])

    def beat(self):
        host = self.server.split("//")[-1].split(":")[0]
        r = self._post("/api/agent/heartbeat", dict(name=self.name, os=self.os, ip=local_ip(host),
                       agent_version=VERSION, role=self.role, metrics=collect_metrics()))
        if r.status_code == 401: self.ident["token"] = None; raise PermissionError("Token rejected - will re-enroll")
        r.raise_for_status(); self.config = r.json()["config"]

    def run(self):
        started = False
        while True:
            try:
                if not self.ident["token"]: self.register()
                if not started:
                    for k, fn in MODULES.items(): threading.Thread(target=self._module_loop, args=(k, fn), daemon=True).start()
                    threading.Thread(target=self._job_loop, daemon=True).start(); started = True
                self.beat(); self.flush()
            except PermissionError as e: log.error("%s", e)
            except Exception as e: log.warning("Server unreachable, will retry: %s", e)
            time.sleep(self.config.get("intervals", {}).get("heartbeat", 30))

def main():
    load_dotenv(Path(__file__).parent / "agent.env")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.StreamHandler(), logging.FileHandler(state_dir() / "agent.log")])
    server, key = os.environ.get("PULSECHECK_SERVER"), os.environ.get("PULSECHECK_ENROLL_KEY")
    if not server or not key: sys.exit("Set PULSECHECK_SERVER and PULSECHECK_ENROLL_KEY in agent/agent.env")
    ca = os.environ.get("PULSECHECK_CA_BUNDLE") or True  # path to server.crt for self-signed HTTPS
    Agent(server, key, verify=ca).run()

if __name__ == "__main__": main()
