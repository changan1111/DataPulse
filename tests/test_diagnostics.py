import os, sys, socket, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "agent"), str(ROOT / "server")]
from diagnostics import common, lan, internet, nas, apps, workstation
from app.states import device_state, aggregate, medians

THR = dict(dns_ms=300, http_ms=2000, ping_ms=50, loss_pct=5, nas_read_mbps=50, nas_write_mbps=30, nas_list_ms=500,
           nas_stat_ms=200, app_ms=3000, cpu_pct=90, mem_pct=90, disk_free_gb=10)

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/slow": time.sleep(3)
        code = 503 if self.path == "/down" else 200
        self.send_response(code); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass

class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), H); cls.port = cls.srv.server_port
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
    @classmethod
    def tearDownClass(cls): cls.srv.shutdown()

class Http(Base):
    def test_ok_has_stage_timings(self):
        r = common.http_probe(f"http://127.0.0.1:{self.port}/"); self.assertTrue(r["ok"]); self.assertEqual(r["status_code"], 200)
        for k in ("dns_ms", "connect_ms", "ttfb_ms", "total_ms"): self.assertIsNotNone(r[k])
    def test_timeout_is_reported(self):
        r = common.http_probe(f"http://127.0.0.1:{self.port}/slow", timeout=1); self.assertFalse(r["ok"]); self.assertTrue(r["timeout"])
    def test_refused(self):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
        r = common.http_probe(f"http://127.0.0.1:{p}/"); self.assertFalse(r["ok"]); self.assertEqual(r["error_kind"], "connect")
    def test_bad_dns(self):
        r = common.http_probe("http://no-such-host.invalid/"); self.assertEqual(r["error_kind"], "dns")

class Blaze(Base):
    def cfg(self, path="/", expect=200, auth="none"):
        return dict(blaze=dict(base_url=f"http://127.0.0.1:{self.port}", health_path=path, expect_status=expect, timeout=5, auth=auth), apps=[], thresholds=THR)
    def test_ok(self): self.assertEqual(apps.run(self.cfg(), {})[0]["status"], "ok")
    def test_http_error_not_silent(self):
        r = apps.run(self.cfg("/down"), {})[0]; self.assertEqual(r["status"], "failed"); self.assertIn("503", r["error"])
    def test_expected_status_configurable(self): self.assertEqual(apps.run(self.cfg("/down", 503), {})[0]["status"], "ok")
    def test_missing_credentials_skipped_with_reason(self):
        os.environ.pop("BLAZE_USERNAME", None); r = apps.run(self.cfg(auth="basic"), {})[0]
        self.assertEqual(r["status"], "skipped"); self.assertIn("agent.env", r["error"])

class Internet(Base):
    def test_summary_and_outage(self):
        cfg = dict(internet=dict(dns_hosts=["localhost"], https_urls=[f"http://127.0.0.1:{self.port}/"], ping_hosts=[]), thresholds=THR)
        self.assertEqual(internet.run(cfg, {})[-1]["status"], "ok")
        cfg["internet"] = dict(dns_hosts=["no-such-host.invalid"], https_urls=["http://no-such-host.invalid/"], ping_hosts=[])
        r = internet.run(cfg, {})[-1]; self.assertEqual((r["target"], r["status"]), ("internet", "failed"))
    def test_nothing_configured_is_skipped(self):
        self.assertEqual(internet.run(dict(internet=dict(), thresholds=THR), {})[-1]["status"], "skipped")

class Lan(unittest.TestCase):
    def test_parsers(self):
        self.assertEqual(common.parse_ping("3 packets transmitted, 3 received, 0.0% packet loss\nround-trip min/avg/max/stddev = 1.0/2.5/4.0/1.0 ms"), (0.0, 2.5))
        self.assertEqual(common.parse_ping("Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),\n Average = 3ms"), (0.0, 3.0))
        self.assertEqual(common.parse_gateway("   gateway: 10.1.1.1\n", "Darwin"), "10.1.1.1")
        self.assertEqual(common.parse_gateway("default via 10.2.2.1 dev eth0", "Linux"), "10.2.2.1")
        self.assertEqual(common.parse_gateway("0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.5 50\n0.0.0.0 0.0.0.0 10.0.0.1 10.0.0.5 20", "Windows"), "10.0.0.1")
    def test_ping_injection_rejected(self): self.assertFalse(common.ping("8.8.8.8; rm -rf /")["available"])
    def test_failed_ping_alone_is_not_failure(self):
        orig, orig_t = lan.ping, lan.tcp_probe
        lan.ping = lambda h, c=4: dict(available=True, loss_pct=100.0, avg_ms=None, error=None)
        lan.tcp_probe = lambda h, p, t=3: dict(ok=False, connect_ms=None, timeout=True, error="timeout")
        try:
            r = lan.run(dict(lan=dict(gateway="203.0.113.1", servers=[]), thresholds=THR), {})[0]
            self.assertEqual(r["status"], "unverified"); self.assertIn("not proof", " ".join(r["notes"]).lower())
        finally: lan.ping, lan.tcp_probe = orig, orig_t
    def test_server_tcp_port(self):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(); p = s.getsockname()[1]
        try: self.assertEqual(lan.run(dict(lan=dict(gateway="127.0.0.1", servers=[f"127.0.0.1:{p}"]), thresholds=THR), {})[-1]["status"], "ok")
        finally: s.close()
        self.assertEqual(lan.run(dict(lan=dict(gateway="127.0.0.1", servers=[f"127.0.0.1:{p}"]), thresholds=THR), {})[-1]["status"], "failed")

class Nas(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.root = self.tmp.name
        os.makedirs(os.path.join(self.root, "_pc")); self.td = os.path.join(self.root, "_pc")
        self.l = socket.socket(); self.l.bind(("127.0.0.1", 0)); self.l.listen(); self.port = self.l.getsockname()[1]
        self.ctx = dict(device_id="abcdef12-0000-4000-8000-000000000000", os_name="Darwin 1")
        self.thr = {**THR, "nas_read_mbps": 0, "nas_write_mbps": 0}
    def tearDown(self): self.l.close(); self.tmp.cleanup()
    def n(self, **kw): return {**dict(name="T", host="127.0.0.1", port=self.port, path_windows="", path_macos=self.root, test_dir="_pc", test_size_mb=4, read_only=True), **kw}
    def test_read_only_never_writes_and_explains(self):
        before = set(os.listdir(self.td)); r = nas.run_one(self.n(), self.thr, self.ctx)
        self.assertEqual(set(os.listdir(self.td)), before); self.assertFalse(r["metrics"]["io_tested"])
        self.assertIn("pulsecheck_readtest.bin", " ".join(r["notes"])); self.assertIsNotNone(r["metrics"]["list_ms"])
    def test_read_only_reads_provisioned_file(self):
        open(os.path.join(self.td, nas.READFILE), "wb").write(os.urandom(2 * 1024 * 1024))
        r = nas.run_one(self.n(), self.thr, self.ctx); self.assertIsNotNone(r["metrics"]["read_mbps"]); self.assertEqual(r["status"], "ok")
    def test_write_mode_cleans_only_own_file(self):
        other = os.path.join(self.td, "newsroom_clip.mxf"); open(other, "wb").write(b"precious")
        r = nas.run_one(self.n(read_only=False), self.thr, self.ctx)
        self.assertEqual(os.listdir(self.td), ["newsroom_clip.mxf"]); self.assertEqual(open(other, "rb").read(), b"precious")
        self.assertIsNotNone(r["metrics"]["write_mbps"])
    def test_size_bounded(self):
        r = nas.run_one(self.n(read_only=False, test_size_mb=1), self.thr, self.ctx); self.assertEqual(r["metrics"]["test_size_mb"], 1)
        r = nas.run_one(self.n(read_only=False, test_size_mb=0), self.thr, self.ctx); self.assertEqual(r["metrics"]["test_size_mb"], 1)  # floor; ceiling is 256 in code
    def test_unmounted_is_skipped_not_failed(self):
        r = nas.run_one(self.n(path_macos="/nonexistent/share"), self.thr, self.ctx); self.assertEqual(r["status"], "skipped"); self.assertTrue(r["error"])
    def test_host_down_and_unmounted_is_failed(self):
        self.l.close(); r = nas.run_one(self.n(path_macos=""), self.thr, self.ctx); self.assertEqual(r["status"], "failed")
    def test_path_traversal_rejected(self):
        with self.assertRaises(ValueError): nas.safe_testdir(self.root, "../etc")
        with self.assertRaises(ValueError): nas.safe_testdir(self.root, "/abs")
        r = nas.run_one(self.n(test_dir=".."), self.thr, self.ctx); self.assertEqual(r["status"], "failed")
    def test_hung_share_reported_as_timeout(self):
        orig = nas._list; nas._list = lambda root: time.sleep(5)
        old = nas.run_with_timeout; nas.run_with_timeout = lambda fn, t, *a: old(fn, 0.5 if fn is nas._list else t, *a)
        try: r = nas.run_one(self.n(), self.thr, self.ctx)
        finally: nas._list, nas.run_with_timeout = orig, old
        self.assertEqual(r["status"], "failed"); self.assertTrue(r["metrics"]["timeout"])

class Workstation(unittest.TestCase):
    def test_metrics_and_thresholds(self):
        r = workstation.run(dict(thresholds=THR), {})[0]; self.assertIn(r["status"], ("ok", "degraded")); self.assertIsNotNone(r["metrics"]["mem"])
        r = workstation.run(dict(thresholds={**THR, "mem_pct": -1}), {})[0]; self.assertEqual(r["status"], "degraded")
    def test_disk_benchmark_cleans_up(self):
        before = set(os.listdir(tempfile.gettempdir())); b = workstation.disk_benchmark(2)
        self.assertGreater(b["write_mbps"], 0); self.assertFalse([f for f in set(os.listdir(tempfile.gettempdir())) - before if f.startswith("pulsecheck_")])

class States(unittest.TestCase):
    def test_single_failure_is_not_failed(self): self.assertEqual(device_state(["failed", "ok", "ok"], 3), "suspect")
    def test_sustained_failure(self): self.assertEqual(device_state(["failed"] * 3 + ["ok"], 3), "failed")
    def test_sustained_degraded(self): self.assertEqual(device_state(["degraded", "failed", "degraded"], 3), "degraded")
    def test_recovery(self): self.assertEqual(device_state(["ok", "failed", "failed", "failed"], 3), "ok")
    def test_neutral_statuses(self): self.assertEqual(device_state(["unverified", "unverified"], 3), "unverified")
    def test_aggregate(self):
        self.assertEqual(aggregate({"a": "ok", "b": "failed", "c": "ok"})["state"], "degraded")
        self.assertEqual(aggregate({"a": "failed"})["state"], "failed"); self.assertEqual(aggregate({})["state"], "not_measured")
        self.assertEqual(aggregate({"a": "ok", "b": "suspect"})["state"], "watch"); self.assertEqual(aggregate({"a": "ok", "b": "failed"})["affected"], 1)
    def test_medians_ignore_non_numeric(self): self.assertEqual(medians([{"x": 1, "ok": True, "s": "a"}, {"x": 3}]), {"x": 2})

if __name__ == "__main__": unittest.main()
