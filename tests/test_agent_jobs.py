import os, sys, tempfile, unittest, zipfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path[:0] = [str(ROOT / "agent"), str(ROOT / "scripts")]
import agent as A
from diagnostics import full
from make_agent_package import build

CFG = dict(lan=dict(gateway="127.0.0.1", servers=[]), internet=dict(dns_hosts=["localhost"], https_urls=[], ping_hosts=[]), nas=[], blaze=None, apps=[],
           thresholds=dict(dns_ms=300, http_ms=2000, ping_ms=50, loss_pct=5, nas_read_mbps=50, nas_write_mbps=30, nas_list_ms=500, nas_stat_ms=200, app_ms=3000, cpu_pct=100, mem_pct=100, disk_free_gb=0))

class Jobs(unittest.TestCase):
    def agent(self): return A.Agent("https://x", "k", state=Path(tempfile.mkdtemp()))
    def test_unapproved_job_kind_is_refused_not_executed(self):
        a, sent = self.agent(), []
        a._post = lambda path, body, tries=3: sent.append((path, body))
        a._run_job(dict(job_id=5, run_id=1, kind="run_shell"))
        self.assertEqual(len(sent), 1); self.assertTrue(sent[0][0].endswith("/complete")); self.assertFalse(sent[0][1]["ok"]); self.assertIn("refused", sent[0][1]["error"])
    def test_full_run_reports_every_step_and_uploads(self):
        prog, up = [], []
        full.run_full(CFG, dict(device_id="abcdef12-0", os_name="Darwin 1"), lambda *a: prog.append(a), lambda r: up.extend(r))
        self.assertEqual([p[0] for p in prog if p[1] == "running"], ["workstation", "lan", "internet", "nas", "apps", "extras"])
        self.assertEqual(len([p for p in prog if p[1] == "done"]), 6)
        mods = {(r["module"], r["target"]) for r in up}; self.assertIn(("workstation", "disk_benchmark"), mods); self.assertIn(("workstation", "self"), mods)
    def test_crashed_step_is_reported_as_failed(self):
        orig = full.STEPS; full.STEPS = [("lan", lambda c, x: 1 / 0)]; up = []
        try: full.run_full(CFG, {}, lambda *a: None, lambda r: up.extend(r))
        finally: full.STEPS = orig
        self.assertEqual(up[0]["status"], "failed"); self.assertIn("crashed", up[0]["error"])

class Package(unittest.TestCase):
    def test_package_built_from_env_only(self):
        d = Path(tempfile.mkdtemp()); env = d / ".env"; cert = d / "c.crt"; cert.write_text("CERT")
        env.write_text(f"PULSECHECK_PUBLIC_URL=https://srv.local:8443\nPULSECHECK_ENROLL_KEY=abc123\nPULSECHECK_ADMIN_PASSWORD=topsecret\nPULSECHECK_TLS_CERT={cert}\n")
        zp, url, has = build(env, d / "out"); self.assertTrue(has)
        z = zipfile.ZipFile(zp); names = z.namelist(); ae = z.read("pulsecheck-agent/agent.env").decode()
        self.assertIn("PULSECHECK_SERVER=https://srv.local:8443", ae); self.assertIn("PULSECHECK_ENROLL_KEY=abc123", ae)
        self.assertIn("pulsecheck-agent/diagnostics/full.py", names); self.assertIn("pulsecheck-agent/server.crt", names)
        self.assertFalse(any("topsecret" in z.read(n).decode("utf8", "ignore") for n in names))  # admin password never shipped

class Probe(unittest.TestCase):
    def test_optional_probe_package(self):
        d = Path(tempfile.mkdtemp()); env = d / ".env"; env.write_text("PULSECHECK_PUBLIC_URL=http://srv:8443\nPULSECHECK_ENROLL_KEY=k\n")
        zp, _, _ = build(env, d / "out", role="probe", name="Studio B probe"); ae = zipfile.ZipFile(zp).read("pulsecheck-agent/agent.env").decode()
        self.assertIn("PULSECHECK_ROLE=probe", ae); self.assertIn("PULSECHECK_NAME=Studio B probe", ae)

if __name__ == "__main__": unittest.main()
