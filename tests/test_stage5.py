"""Scenario data comes from tools/simulator.py and is SIMULATED. It only feeds pure logic here; no database is touched."""
import os, plistlib, re, random, sqlite3, sys, tempfile, time, unittest
from collections import defaultdict
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path[:0] = [str(ROOT / "server"), str(ROOT / "tools"), str(ROOT / "scripts"), str(ROOT / "agent")]
import simulator as S, autostart, backup, gen_config_docs
from app.snapshot import Row, build_devices
from app.correlate import correlate
from app.incidents import area_of, fingerprint, evaluate
from app.security import check_password, LoginGuard

CFG = dict(n=3, w=3, factor=2.0, min_samples=30)
def findings(scenario, n=10, upto=10, bad_from=4, bad_until=None):
    series, devs = defaultdict(list), [dict(id=f"d{i}", name=S.NAME.format(i + 1), ip=S.IP.format(seg=S.segment(i, n), host=10 + i), status="online") for i in range(n)]
    for c in range(upto):
        for i in range(n):
            _, res = S.device_cycle(scenario, i, n, S.is_bad(scenario, c, bad_from, bad_until), random.Random(f"{i}-{c}"))
            for r in res: series[(f"d{i}", r["module"], r["target"])].insert(0, Row(f"t{c:02d}", r["status"], r["metrics"], r["notes"], r["error"]))
    ds = build_devices(devs, series, {}, CFG); return correlate(ds)

class Scenarios(unittest.TestCase):
    def top(self, sc, **kw): fs = findings(sc, **kw); return fs[0] if fs else None
    def test_healthy_has_no_findings(self): self.assertEqual(findings("healthy"), [])
    def test_nas_slowdown(self):
        f = self.top("nas_slowdown"); self.assertIn("NAS storage", f["component"]); self.assertEqual((f["affected_count"], f["total_reporting"]), (10, 10)); self.assertEqual(area_of(f), "nas")
    def test_blaze_slowdown(self): f = self.top("blaze_slowdown"); self.assertEqual(f["component"], "Blaze application or backend"); self.assertEqual(area_of(f), "blaze")
    def test_internet_outage(self): f = self.top("internet_outage"); self.assertIn("Internet", f["component"]); self.assertEqual(f["severity"], "critical")
    def test_single_workstation(self): f = self.top("single_workstation"); self.assertEqual(f["component"], "Workstation SIM-ED-01"); self.assertEqual(area_of(f), "workstation")
    def test_shared_network_segment(self):
        f = self.top("segment_issue"); self.assertIn("segment 10.0.2.0/24", f["component"]); self.assertEqual(f["affected_count"], 5); self.assertEqual(area_of(f), "network")
    def test_recovery_clears_finding(self): self.assertEqual(findings("recovery", upto=14, bad_until=10), [])
    def test_one_machine_install_sees_the_same_causes(self):
        self.assertIn("NAS storage", self.top("nas_slowdown", n=1)["component"]); self.assertEqual(self.top("blaze_slowdown", n=1)["component"], "Blaze application or backend")
        self.assertIn("Internet", self.top("internet_outage", n=1)["component"]); self.assertEqual(self.top("nas_slowdown", n=1)["confidence"], "medium")

class IncidentLifecycleOnSimulation(unittest.TestCase):
    def test_open_once_and_recover_once(self):
        store, pending, events = {}, {}, []
        for c in range(1, 18):
            fs = findings("recovery", upto=c, bad_until=10)
            for f in fs: f["area"] = area_of(f); f["fingerprint"] = fingerprint(f)
            acts, pending = evaluate([dict(id=k, fingerprint=v["fp"], clear_count=v["clear"]) for k, v in store.items() if v["open"]], fs, pending, dict(open_after=2, recover_after=3))
            for kind, iid, f in acts:
                if kind == "open": store[len(store) + 1] = dict(fp=f["fingerprint"], open=True, clear=0); events.append(("open", c))
                elif kind == "update": store[iid]["clear"] = 0
                elif kind == "clear_tick": store[iid]["clear"] = f
                elif kind == "resolve": store[iid]["open"] = False; events.append(("resolve", c))
        self.assertEqual([e[0] for e in events], ["open", "resolve"]); self.assertLess(events[0][1], events[1][1])

class Security(unittest.TestCase):
    def test_password_policy(self):
        for bad in ("short1", "password123", "aaaaaaaaaaaa", "admin"): self.assertIsNotNone(check_password(bad, "bob"), bad)
        self.assertIsNone(check_password("Newsroom-2026-ok", "bob")); self.assertIsNotNone(check_password("bobbobbob123", "bobbobbob123"))
    def test_login_lockout_and_reset(self):
        t = [0.0]; g = LoginGuard(3, 60, clock=lambda: t[0])
        for _ in range(3): g.fail("k")
        self.assertGreater(g.locked("k"), 0); self.assertEqual(g.locked("other"), 0); t[0] = 61; self.assertEqual(g.locked("k"), 0)
        g.fail("k"); g.ok("k"); g.fail("k"); g.fail("k"); self.assertEqual(g.locked("k"), 0)  # success resets the count
    def test_startup_refuses_weak_secrets(self):
        from app.config import settings
        os.environ["PULSECHECK_ENV"] = "/nonexistent"
        saved = {k: os.environ.get(k) for k in ("PULSECHECK_ENROLL_KEY", "PULSECHECK_ADMIN_PASSWORD")}
        try:
            os.environ["PULSECHECK_ENROLL_KEY"] = "change-me-enroll-key"; self.assertTrue(settings.load().fatal_errors())
            os.environ["PULSECHECK_ENROLL_KEY"] = "short"; self.assertTrue(settings.load().fatal_errors())
            os.environ["PULSECHECK_ENROLL_KEY"] = "a-long-random-enroll-key"; os.environ["PULSECHECK_ADMIN_PASSWORD"] = "change-me-now"
            self.assertEqual(settings.load().fatal_errors(), []); self.assertTrue(settings.load().fatal_errors(need_admin_password=True))
            os.environ["PULSECHECK_ADMIN_PASSWORD"] = "Newsroom-2026-ok"; self.assertEqual(settings.load().fatal_errors(True), [])
        finally:
            for k, v in saved.items(): os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
            settings.load()

class Autostart(unittest.TestCase):
    def test_macos_launchagent(self):
        files, cmds = autostart.commands("install", "server", "/opt/pulsecheck", "darwin", uid=501)
        plist = plistlib.loads(next(iter(files.values())).encode()); self.assertEqual(plist["Label"], "com.pulsecheck.server"); self.assertTrue(plist["KeepAlive"] and plist["RunAtLoad"])
        self.assertTrue(plist["ProgramArguments"][-1].endswith("server/run.py")); self.assertEqual(cmds[-1][:3], ["launchctl", "bootstrap", "gui/501"])
        self.assertIn("LaunchAgents", next(iter(files))); self.assertEqual(autostart.commands("uninstall", "agent", "/x", "darwin", 501)[1][0][1], "bootout")
    def test_windows_task_runs_at_logon_without_admin(self):
        _, cmds = autostart.commands("install", "agent", "C:/pc", "win32"); c = cmds[0]
        self.assertEqual(c[0], "schtasks"); self.assertIn("ONLOGON", c); self.assertIn("LIMITED", c); self.assertIn("start_agent.bat", c[-1]); self.assertEqual(cmds[1][1], "/Run")
    def test_linux_not_silently_ignored(self):
        with self.assertRaises(SystemExit): autostart.commands("install", "server", "/x", "linux")

class Backup(unittest.TestCase):
    def test_backup_and_retention(self):
        d = Path(tempfile.mkdtemp()); db = d / "p.db"; c = sqlite3.connect(db); c.execute("create table t(x)"); c.execute("insert into t values (42)"); c.commit(); c.close()
        b1 = backup.backup(db, d / "b", keep=1); time.sleep(1.1); b2 = backup.backup(db, d / "b", keep=1)
        self.assertEqual([p.name for p in (d / "b").glob("*.db")], [b2.name]); self.assertEqual(sqlite3.connect(b2).execute("select x from t").fetchone()[0], 42)

class ConfigDocs(unittest.TestCase):
    def test_every_option_read_by_the_code_is_documented(self):
        example = (ROOT / ".env.example").read_text(); keys = set()
        for f in ("server/app/config.py", "server/run.py"):
            t = (ROOT / f).read_text(); keys |= set(re.findall(r'(?:_s|_i|_list)\(\s*"([A-Z][A-Z0-9_]+)"', t)) | set(re.findall(r'environ\.get\(\s*"([A-Z][A-Z0-9_]+)"', t))
        keys -= {"PULSECHECK_ENV", "INTERVAL_"}; keys |= {"INTERVAL_" + n.upper() for n in ("heartbeat", "lan", "internet", "nas", "apps", "resources")}; missing = [k for k in sorted(keys) if not re.search(rf"^#?\s*{k}=", example, re.M)]
        self.assertEqual(missing, [], "undocumented options")
        from app.incidents import AREAS
        for a in AREAS: self.assertRegex(example, rf"(?m)^TEAM_{a.upper()}=", a)
    def test_generator_lists_options(self):
        rows = {k: d for k, v, d in gen_config_docs.parse((ROOT / ".env.example").read_text())}
        self.assertIn("THRESH_NAS_CONNECT_MS", rows); self.assertIn("network path", rows["THRESH_NAS_CONNECT_MS"])

class BlazePhases(unittest.TestCase):
    def test_slow_phase_is_named(self):
        from diagnostics import apps
        thr = dict(app_ms=3000)
        for probe, key in ((dict(ok=True, status_code=200, dns_ms=1, connect_ms=5, tls_ms=None, ttfb_ms=5000, total_ms=5100, timeout=False), "ttfb_ms="),
                           (dict(ok=True, status_code=200, dns_ms=1, connect_ms=3000, tls_ms=None, ttfb_ms=50, total_ms=3100, timeout=False), "connect_ms=")):
            apps.http_probe = lambda *a, _p=probe, **k: _p
            r = apps._check("blaze", "Blaze NRCS", "http://x", 200, 5, {}, thr); self.assertEqual(r["status"], "degraded"); self.assertTrue(any(n.startswith(key) for n in r["notes"]), r["notes"])

if __name__ == "__main__": unittest.main()
