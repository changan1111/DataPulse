import os, sys, tempfile, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "server"), str(ROOT / "agent")]
os.environ["PULSECHECK_ENV"] = "/nonexistent"
os.environ["PULSECHECK_DB_URL"] = "sqlite:///" + tempfile.mktemp(suffix=".db")
os.environ.update(PULSECHECK_ENROLL_KEY="test-enroll-key-0123456", PULSECHECK_ADMIN_PASSWORD="test-admin-pw",
                  NAS_1_HOST="10.0.0.5", NAS_1_NAME="TestNAS", NAS_1_TEST_SIZE_MB="9999",
                  BLAZE_BASE_URL="http://blaze.test", APP_1_URL="http://app.test/")

class Security(unittest.TestCase):
    def test_password(self):
        from app.security import hash_password, verify_password
        h = hash_password("secret"); self.assertTrue(verify_password("secret", h))
        self.assertFalse(verify_password("wrong", h)); self.assertNotIn("secret", h)
    def test_rate_limit(self):
        from app.security import RateLimiter
        r = RateLimiter(3); self.assertEqual([r.allow("a") for _ in range(4)], [True]*3 + [False]); self.assertTrue(r.allow("b"))

class Config(unittest.TestCase):
    def test_targets_from_env_and_clamp(self):
        from app.config import settings; settings.load(); t = settings.targets()
        self.assertEqual(t["nas"][0]["host"], "10.0.0.5"); self.assertEqual(t["nas"][0]["test_size_mb"], 256)  # bounded
        self.assertTrue(t["nas"][0]["read_only"]); self.assertEqual(t["blaze"]["base_url"], "http://blaze.test")
        self.assertNotIn("password", str(t).lower())  # credentials never pushed to agents

class AgentLocal(unittest.TestCase):
    def test_identity_persists_and_metrics_real(self):
        import agent as A
        with tempfile.TemporaryDirectory() as d:
            i1 = A.load_identity(Path(d)); i2 = A.load_identity(Path(d)); self.assertEqual(i1["device_id"], i2["device_id"])
        m = A.collect_metrics(); self.assertTrue(0 <= m["cpu"] <= 100); self.assertTrue(0 <= m["mem"] <= 100)

try:
    from fastapi.testclient import TestClient
    HAVE_API = True
except Exception: HAVE_API = False

@unittest.skipUnless(HAVE_API, "fastapi not installed")
class API(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app.config import settings; settings.load()
        from app.main import app; cls.c = TestClient(app); cls.c.__enter__()
        cls.tok = cls.c.post("/api/auth/login", json={"username": "admin", "password": "test-admin-pw"}).json()["token"]
        cls.H = {"Authorization": "Bearer " + cls.tok}
    def reg(self, key="test-enroll-key-0123456", did="11111111-1111-4111-8111-111111111111"):
        return self.c.post("/api/agent/register", json=dict(device_id=did, name="ED-01", enroll_key=key))
    def test_login_fail(self): self.assertEqual(self.c.post("/api/auth/login", json={"username": "admin", "password": "x"}).status_code, 401)
    def test_requires_auth(self): self.assertEqual(self.c.get("/api/workstations").status_code, 401)
    def test_bad_enroll_key(self): self.assertEqual(self.reg("nope").status_code, 403)
    def test_register_heartbeat_dashboard(self):
        r = self.reg(); self.assertEqual(r.status_code, 200); tok = r.json()["token"]
        h = {"X-Device-Id": "11111111-1111-4111-8111-111111111111", "X-Device-Token": tok}
        self.assertEqual(self.c.post("/api/agent/heartbeat", json={"name": "ED-01", "metrics": {"cpu": 12.5}}, headers=h).status_code, 200)
        bad = {**h, "X-Device-Token": "wrong"}
        self.assertEqual(self.c.post("/api/agent/heartbeat", json={"name": "x"}, headers=bad).status_code, 401)
        self.assertEqual(self.c.post("/api/agent/heartbeat", json={"name": "x", "metrics": {"cpu": 500}}, headers=h).status_code, 422)
        row = [w for w in self.c.get("/api/workstations", headers=self.H).json() if w["name"] == "ED-01"][0]
        self.assertEqual(row["status"], "online"); self.assertEqual(row["cpu"], 12.5); self.assertIsNone(row["nas"])
        self.assertGreaterEqual(self.c.get("/api/overview", headers=self.H).json()["workstations"]["online"], 1)
    def test_results_ingest_and_states(self):
        did = "33333333-3333-4333-8333-333333333333"; tok = self.reg(did=did).json()["token"]
        h = {"X-Device-Id": did, "X-Device-Token": tok}
        def send(st): return self.c.post("/api/agent/results", headers=h, json={"results": [dict(module="nas", target="Main NAS", status=st, metrics={"list_ms": 900.0, "read_mbps": 12.0})]})
        send("failed"); self.assertEqual(send("ok").status_code, 200)  # one failure then ok -> not failed
        bad = self.c.post("/api/agent/results", headers=h, json={"results": [dict(module="nas", target="x", status="exploded")]}); self.assertEqual(bad.status_code, 422)
        self.assertEqual(self.c.post("/api/agent/results", json={"results": []}).status_code, 401)
        nas = [c for c in self.c.get("/api/infrastructure", headers=self.H).json() if c["module"] == "nas"][0]
        self.assertNotEqual(nas["state"], "failed"); self.assertEqual(nas["metrics"]["list_ms"], 900.0)
        for _ in range(3): send("failed")
        row = [w for w in self.c.get("/api/workstations", headers=self.H).json() if w["id"] == did][0]; self.assertEqual(row["nas"]["state"], "failed")
        self.assertTrue(self.c.get(f"/api/workstations/{did}/latest", headers=self.H).json())
    def test_incident_endpoints(self):
        self.assertEqual(self.c.get("/api/incidents", headers=self.H).status_code, 200)
        self.assertEqual(self.c.get("/api/incidents/999999", headers=self.H).status_code, 404)
        self.assertEqual(self.c.get("/api/incidents").status_code, 401)
        r = self.c.get("/api/responsibility", headers=self.H).json(); self.assertTrue({a["area"] for a in r["areas"]} >= {"nas", "network", "internet", "blaze"})
        self.assertIn("No alert channel", self.c.post("/api/alerts/test", headers=self.H).json()["results"][0]["error"])
    def test_probe_role_registration(self):
        did = "44444444-4444-4444-8444-444444444444"
        self.assertEqual(self.c.post("/api/agent/register", json=dict(device_id=did, name="P", enroll_key="test-enroll-key-0123456", role="probe")).status_code, 200)
        self.assertEqual([w for w in self.c.get("/api/workstations", headers=self.H).json() if w["id"] == did][0]["role"], "probe")
        self.assertEqual(self.c.post("/api/agent/register", json=dict(device_id=did, name="P", enroll_key="test-enroll-key-0123456", role="root")).status_code, 422)
    def test_security_headers_and_simulation_guard(self):
        h = self.c.get("/").headers; self.assertEqual(h["x-frame-options"], "DENY"); self.assertIn("default-src", h["content-security-policy"])
        self.assertEqual(self.c.get("/api/overview", headers=self.H).headers["cache-control"], "no-store")
        self.assertEqual(self.c.post("/api/agent/register", json=dict(device_id="55555555-5555-4555-8555-555555555555", name="SIM-ED-01", enroll_key="test-enroll-key-0123456")).status_code, 403)
    def test_user_management(self):
        self.assertEqual(self.c.post("/api/users", headers=self.H, json=dict(username="viewer1", password="weak")).status_code, 422)
        self.assertEqual(self.c.post("/api/users", headers=self.H, json=dict(username="viewer1", password="Strong-pass-2026", role="viewer")).status_code, 200)
        vt = self.c.post("/api/auth/login", json=dict(username="viewer1", password="Strong-pass-2026")).json()["token"]; VH = {"Authorization": "Bearer " + vt}
        self.assertEqual(self.c.post("/api/users", headers=VH, json=dict(username="x1x", password="Strong-pass-2026")).status_code, 403)
        self.assertEqual(self.c.post("/api/diagnostics", headers=VH, json=dict(device_ids=["x"])).status_code, 403)
        self.assertEqual(self.c.get("/api/workstations", headers=VH).status_code, 200)
        me = [u for u in self.c.get("/api/users", headers=self.H).json() if u["username"] == "admin"][0]
        self.assertEqual(self.c.delete(f"/api/users/{me['id']}", headers=self.H).status_code, 400)
        self.c.post("/api/auth/logout", headers=VH); self.assertEqual(self.c.get("/api/workstations", headers=VH).status_code, 401)
    def test_login_lockout(self):
        codes = [self.c.post("/api/auth/login", json=dict(username="nobody", password="x")).status_code for _ in range(6)]
        self.assertEqual(codes[:5], [401] * 5); self.assertEqual(codes[5], 429)
    def test_timeline_and_evidence_endpoints(self):
        r = self.c.get("/api/timeline?at=2001-01-01T00:00:00Z", headers=self.H).json(); self.assertIn("Insufficient evidence", r["headline"])
        self.assertEqual(self.c.get("/api/timeline?at=notatime", headers=self.H).status_code, 400)
        self.assertEqual(self.c.get("/api/incidents/999999/evidence", headers=self.H).status_code, 404)
        self.assertTrue(self.c.get("/api/timeline/report.pdf?at=2001-01-01T00:00:00Z", headers=self.H).content.startswith(b"%PDF"))
    def test_revoke(self):
        did = "22222222-2222-4222-8222-222222222222"; tok = self.reg(did=did).json()["token"]
        self.assertEqual(self.c.delete(f"/api/workstations/{did}", headers=self.H).status_code, 200)
        self.assertEqual(self.c.post("/api/agent/heartbeat", json={"name": "x"}, headers={"X-Device-Id": did, "X-Device-Token": tok}).status_code, 401)

if __name__ == "__main__": unittest.main()
