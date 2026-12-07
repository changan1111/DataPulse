"""Stage 6: Blaze API probe (against a FAKE Blaze) and the Storigen ON/OFF comparison. Synthetic data only."""
import json, os, sys, tempfile, threading, time, unittest, uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "server"), str(ROOT / "agent")]
os.environ.setdefault("PULSECHECK_ENV", "/nonexistent")
os.environ.setdefault("PULSECHECK_DB_URL", "sqlite:///" + tempfile.mktemp(suffix=".db"))
os.environ.setdefault("PULSECHECK_ENROLL_KEY", "test-enroll-key-0123456"); os.environ.setdefault("PULSECHECK_ADMIN_PASSWORD", "test-admin-pw")
from app import storigen as S
from diagnostics import blazeapi

UTC = timezone.utc
T0 = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
def mk(state_t, state): return (T0 + timedelta(minutes=state_t), state)
def row(minute, ms, status="ok", target="session", module="blazeapi", sec=0):
    return dict(ts=T0 + timedelta(minutes=minute, seconds=sec), device="d1", module=module, target=target, status=status,
                metrics=dict(total_ms=ms, connect_ms=2.0, ttfb_ms=max(ms - 3, 0)) if ms is not None else {})
def series(a, b, ms, every=15, **kw): return [row(m, ms, sec=s, **kw) for m in range(a, b) for s in range(0, 60, every)]

class Logic(unittest.TestCase):
    END = T0 + timedelta(minutes=120)
    def test_intervals_merge_duplicates_and_clip(self):
        iv = S.intervals([mk(0, "off"), mk(5, "off"), mk(60, "on")], T0 + timedelta(minutes=10), self.END)
        self.assertEqual([(i["state"], i["start"], i["end"]) for i in iv], [("off", T0 + timedelta(minutes=10), T0 + timedelta(minutes=60)), ("on", T0 + timedelta(minutes=60), self.END)])
        self.assertEqual(S.intervals([], T0, self.END), [])
    def test_on_slower_and_settling_excluded(self):
        marks = [mk(0, "off"), mk(60, "on")]
        rows = series(0, 2, 9000) + series(2, 60, 40) + series(60, 62, 9000) + series(62, 120, 300)      # first 2 min after each switch are huge but must not count
        r = S.build_report(marks, rows, T0, self.END)
        p = r["probes"][0]; self.assertEqual(p["off"]["median"], 40); self.assertEqual(p["on"]["median"], 300); self.assertEqual(p["off"]["worst"], 40)
        self.assertEqual(p["settling"]["n"], 16); self.assertEqual(p["verdict"]["code"], "on_slower"); self.assertEqual(r["overall"]["code"], "on_slower")
    def test_no_difference(self):
        rows = series(0, 60, 40) + series(60, 120, 44)
        r = S.build_report([mk(0, "off"), mk(60, "on")], rows, T0, self.END); self.assertEqual(r["probes"][0]["verdict"]["code"], "no_difference"); self.assertEqual(r["overall"]["code"], "no_difference")
    def test_off_slower_is_not_blamed_on_storigen(self):
        rows = series(0, 60, 400) + series(60, 120, 40)
        r = S.build_report([mk(0, "off"), mk(60, "on")], rows, T0, self.END); self.assertEqual(r["probes"][0]["verdict"]["code"], "on_faster"); self.assertEqual(r["overall"]["code"], "no_difference")
    def test_not_enough_data_and_one_state(self):
        r = S.build_report([mk(0, "off"), mk(10, "on")], series(0, 20, 40, every=60), T0, self.END); self.assertEqual(r["probes"][0]["verdict"]["code"], "not_enough_data")
        r = S.build_report([mk(0, "on")], series(0, 60, 40), T0, self.END); self.assertEqual(r["overall"]["code"], "one_state")
        self.assertEqual(S.build_report([], series(0, 60, 40), T0, self.END)["overall"]["code"], "no_marks")
    def test_failures_counted_not_averaged(self):
        rows = series(0, 60, 40) + series(60, 120, 40)
        rows += [row(70 + i, None, "failed", sec=1) for i in range(10)]
        p = S.build_report([mk(0, "off"), mk(60, "on")], rows, T0, self.END)["probes"][0]
        self.assertEqual(p["on"]["fail"], 10); self.assertEqual(p["on"]["median"], 40); self.assertEqual(p["verdict"]["code"], "on_slower")    # 10 of 250 = 4% failures vs 0%
    def test_mixed_when_only_one_on_period_slow(self):
        marks = [mk(0, "off"), mk(40, "on"), mk(80, "off"), mk(120, "on")]
        rows = series(0, 40, 40) + series(42, 80, 600) + series(80, 120, 40) + series(122, 160, 40)
        r = S.build_report(marks, rows, T0, T0 + timedelta(minutes=160)); self.assertEqual(r["probes"][0]["verdict"]["code"], "mixed")
    def test_recovery_after_switch_off(self):
        marks = [mk(0, "on"), mk(60, "off")]
        rows = series(0, 60, 300) + series(60, 63, 300) + series(63, 120, 40)
        p = S.build_report(marks, rows, T0, self.END)["probes"][0]
        self.assertIn("after about 4 minutes", p["recovery_text"]); self.assertEqual(p["recovery"]["off"][0], 300)
    def nas(self, a, b, lst, rd, conn=2.0, status="ok", target="Main", sec=0):
        return [dict(ts=T0 + timedelta(minutes=m, seconds=s), device="d1", module="nas", target=target, status=status, metrics=dict(tcp_connect_ms=conn, list_ms=lst, read_mbps=rd)) for m in range(a, b) for s in range(0, 60, 30)]
    def test_nas_compared_and_higher_is_better(self):
        marks = [mk(0, "off"), mk(60, "on")]
        rows = series(0, 120, 40) + self.nas(0, 60, 30, 200) + self.nas(60, 120, 300, 20)          # Blaze unchanged; NAS listing 10x slower and read speed 10x lower with Storigen ON
        r = S.build_report(marks, rows, T0, self.END); by = {p["label"]: p for p in r["probes"]}
        self.assertEqual(by["NAS 'Main': folder listing"]["verdict"]["code"], "on_slower"); self.assertEqual(by["NAS 'Main': read speed"]["verdict"]["code"], "on_slower")
        self.assertEqual(by["NAS 'Main': connection time"]["verdict"]["code"], "no_difference"); self.assertEqual(by["Blaze API (session)"]["verdict"]["code"], "no_difference")
        self.assertNotIn("NAS 'Main': write speed", by)                        # not measured (read-only mode) -> not invented
        g = {x["group"]: x for x in r["groups"]}; self.assertEqual(g["Blaze"]["code"], "no_difference"); self.assertEqual(g["NAS"]["code"], "on_slower"); self.assertEqual(r["overall"]["code"], "on_slower")
        self.assertEqual(by["NAS 'Main': read speed"]["on"]["tail"], 20); self.assertEqual(by["NAS 'Main': read speed"]["on"]["worst"], 20)
        h = S.render_fragment(r); self.assertIn("NAS &#x27;Main&#x27;: folder listing", h); self.assertIn("Lowest 5%", h); self.assertIn("MB/s", h)
    def test_nas_read_speed_recovers_after_switch_off(self):
        marks = [mk(0, "on"), mk(60, "off")]
        rows = self.nas(0, 60, 30, 20) + self.nas(60, 63, 30, 20) + self.nas(63, 120, 30, 200)    # read speed climbs back 3 min after switching OFF
        p = {p["label"]: p for p in S.build_report(marks, rows, T0, self.END)["probes"]}["NAS 'Main': read speed"]
        self.assertEqual(p["verdict"]["code"], "on_slower"); self.assertIn("after about 4 minutes", p["recovery_text"])
    def test_no_nas_data_is_said_not_hidden(self):
        r = S.build_report([mk(0, "off"), mk(60, "on")], series(0, 120, 40), T0, self.END); self.assertTrue(any("No NAS measurements" in n for n in r["notes"])); self.assertEqual([g["group"] for g in r["groups"]], ["Blaze"])
    def test_nas_failures_are_counted(self):
        rows = self.nas(0, 60, 30, 200) + self.nas(60, 120, 30, 200) + [dict(ts=T0 + timedelta(minutes=70 + i), device="d1", module="nas", target="Main", status="failed", metrics={}) for i in range(10)]
        p = {p["label"]: p for p in S.build_report([mk(0, "off"), mk(60, "on")], rows, T0, self.END)["probes"]}["NAS 'Main': folder listing"]
        self.assertEqual(p["on"]["fail"], 10); self.assertEqual(p["verdict"]["code"], "on_slower")
    def test_state_at(self):
        m = [mk(0, "off"), mk(10, "on")]; self.assertIsNone(S.state_at(m, T0 - timedelta(minutes=1))); self.assertEqual(S.state_at(m, T0 + timedelta(minutes=5)), "off"); self.assertEqual(S.state_at(m, T0 + timedelta(minutes=11)), "on")
    def test_html_is_escaped(self):
        rows = series(0, 60, 40, target="<img src=x onerror=alert(1)>") + series(60, 120, 44, target="<img src=x onerror=alert(1)>")
        h = S.render_html(S.build_report([mk(0, "off"), mk(60, "on")], rows, T0, self.END)); self.assertNotIn("<img", h); self.assertIn("&lt;img", h); self.assertIn("<!doctype html>", h)
        self.assertNotIn("<!doctype", S.render_fragment(S.build_report([], [], T0, self.END)))

# ---------------- fake Blaze ----------------
class FakeBlaze(BaseHTTPRequestHandler):
    sids, logins, hits, delay, refuse, session_n = set(), 0, 0, 0.0, False, 0
    def _send(self, code, body=b"{}", extra=()):
        self.send_response(code); [self.send_header(k, v) for k, v in extra]; self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        cls = type(self); n = int(self.headers.get("Content-Length") or 0); form = self.rfile.read(n).decode(); cls.logins += 1
        if cls.refuse or "username=probe" not in form or "password=S3CR3T9x" not in form: return self._send(401)
        cls.session_n += 1; sid = f"SID{cls.session_n}"; cls.sids.add(sid)
        self._send(201, b"", [("Set-Cookie", f"sessionId={sid};Version=1;Path=/"), ("Location", f"/DataService/sessions/{sid}")])
    def do_GET(self):
        cls = type(self); cls.hits += 1; time.sleep(cls.delay)
        ck = self.headers.get("Cookie", ""); sid = ck.split("sessionId=")[1].split(";")[0] if "sessionId=" in ck else ""
        if "/missing" in self.path: return self._send(404, b'{"errors":["notFound"]}')
        if sid not in cls.sids: return self._send(400, b'{"errors":["invalid.sessionId"]}')
        self._send(200, b'{"ok":true}')
    def log_message(self, *a): pass

CFG = lambda port, ms=1500: dict(blaze=dict(base_url=f"http://127.0.0.1:{port}"), blazeapi=dict(paths=[dict(label="session", path="/DataService/sessions/{sid}")], timeout=4),
                                 thresholds=dict(blaze_api_ms=ms))
ENV = dict(BLAZE_API_USERNAME="probe", BLAZE_API_PASSWORD_HASH="S3CR3T9x")

class Probe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeBlaze); cls.port = cls.srv.server_port; threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
    @classmethod
    def tearDownClass(cls): cls.srv.shutdown()
    def setUp(self):
        FakeBlaze.sids, FakeBlaze.logins, FakeBlaze.hits, FakeBlaze.delay, FakeBlaze.refuse, FakeBlaze.session_n = set(), 0, 0, 0.0, False, 0; blazeapi.reset()
        self.env = mock.patch.dict(os.environ, ENV); self.env.start(); self.addCleanup(self.env.stop)
        for k in ("BLAZE_API_SESSION_ID", "BLAZE_API_ON_WORKSTATION"): os.environ.pop(k, None)
    def test_logs_in_once_and_times_the_call(self):
        for _ in range(3): r = blazeapi.run(CFG(self.port), dict(role="central"))
        self.assertEqual(len(r), 1); self.assertEqual((r[0]["module"], r[0]["target"], r[0]["status"]), ("blazeapi", "session", "ok"))
        for k in ("total_ms", "ttfb_ms", "connect_ms", "status_code"): self.assertIsNotNone(r[0]["metrics"][k])
        self.assertEqual(FakeBlaze.logins, 1)
    def test_expired_session_renews_itself(self):
        blazeapi.run(CFG(self.port), dict(role="central")); FakeBlaze.sids.clear()
        r = blazeapi.run(CFG(self.port), dict(role="central"))
        self.assertEqual(r[0]["status"], "ok"); self.assertEqual(FakeBlaze.logins, 2)
    def test_wrong_path_does_not_cause_login_storm(self):
        cfg = CFG(self.port); cfg["blazeapi"]["paths"] = [dict(label="bad", path="/DataService/missing")]
        out = [blazeapi.run(cfg, dict(role="central"))[0] for _ in range(6)]
        self.assertTrue(all(o["status"] == "failed" for o in out)); self.assertIn("check the path", out[0]["error"]); self.assertEqual(FakeBlaze.logins, 2)
    def test_no_credentials_is_skipped_and_leaks_nothing(self):
        for k in ENV: os.environ.pop(k)
        r = blazeapi.run(CFG(self.port), dict(role="central")); self.assertEqual(len(r), 1); self.assertEqual(r[0]["status"], "skipped"); self.assertIn("BLAZE_API", r[0]["error"]); self.assertEqual(FakeBlaze.hits, 0)
    def test_secret_never_in_results(self):
        r = blazeapi.run(CFG(self.port), dict(role="central")); FakeBlaze.refuse = True; FakeBlaze.sids.clear()
        r += blazeapi.run(CFG(self.port), dict(role="central")); self.assertNotIn("S3CR3T9x", json.dumps(r))
    def test_workstations_do_not_probe(self):
        self.assertEqual(blazeapi.run(CFG(self.port), dict(role="workstation")), []); self.assertEqual(FakeBlaze.hits + FakeBlaze.logins, 0)
        os.environ["BLAZE_API_ON_WORKSTATION"] = "1"; self.assertEqual(len(blazeapi.run(CFG(self.port), dict(role="workstation"))), 1)
        self.assertEqual(blazeapi.run(dict(thresholds={}), dict(role="central")), [])      # probe not configured
    def test_slow_answer_is_degraded(self):
        FakeBlaze.delay = 0.25; r = blazeapi.run(CFG(self.port, ms=100), dict(role="central")); self.assertEqual(r[0]["status"], "degraded"); self.assertGreater(r[0]["metrics"]["total_ms"], 200)
    def test_wrong_login_is_not_hammered(self):
        FakeBlaze.refuse = True
        with mock.patch.object(blazeapi, "LOGIN_GAP", 0):
            out = [blazeapi.run(CFG(self.port), dict(role="central"))[0] for _ in range(8)]
        self.assertEqual(FakeBlaze.logins, blazeapi.MAX_LOGIN_FAILS); self.assertTrue(all(o["status"] == "skipped" for o in out)); self.assertIn("paused", out[-1]["error"])
    def test_unreachable_blaze_is_a_failed_result_not_a_crash(self):
        r = blazeapi.run(CFG(1), dict(role="central"))        # port 1: nothing listens (login fails -> skipped) ...
        self.assertEqual(r[0]["status"], "skipped")
        os.environ["BLAZE_API_SESSION_ID"] = "SIDX"; blazeapi.reset(); r = blazeapi.run(CFG(1), dict(role="central")); self.assertEqual(r[0]["status"], "failed"); self.assertTrue(r[0]["error"])

# ---------------- server ----------------
try:
    from fastapi.testclient import TestClient; HAVE = True
except Exception: HAVE = False

@unittest.skipUnless(HAVE, "fastapi not installed")
class Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app.config import settings; settings.load()
        from app.main import app; cls.c = TestClient(app); cls.c.__enter__()
        cls.H = {"Authorization": "Bearer " + cls.c.post("/api/auth/login", json={"username": "admin", "password": os.environ["PULSECHECK_ADMIN_PASSWORD"]}).json()["token"]}
    def setUp(self):
        from app.db import SessionLocal; from app.models import StorigenMark, Measurement
        from sqlalchemy import delete
        with SessionLocal() as db: db.execute(delete(StorigenMark)); db.execute(delete(Measurement).where(Measurement.module == "blazeapi", Measurement.target != "ts-test")); db.execute(delete(Measurement).where(Measurement.module == "nas", Measurement.target == "Main")); db.commit()
    def set(self, st, ago=0, note="", H=None): return self.c.post("/api/storigen/state", headers=H or self.H, json=dict(state=st, minutes_ago=ago, note=note))
    def test_toggle_rules(self):
        self.assertEqual(self.c.get("/api/storigen/state", headers=self.H).json()["state"], "unknown")
        self.assertEqual(self.set("on", 100).status_code, 200); self.assertEqual(self.set("on").status_code, 409)       # double click
        self.assertEqual(self.set("off", 200).status_code, 400)                                                         # before the previous switch
        self.assertEqual(self.set("off", 50, "stopped Storigen").status_code, 200)
        j = self.c.get("/api/storigen/state", headers=self.H).json(); self.assertEqual(j["state"], "off"); self.assertEqual(len(j["marks"]), 2); self.assertEqual(j["marks"][0]["note"], "stopped Storigen")
        self.assertEqual(self.c.post("/api/storigen/state", headers=self.H, json=dict(state="maybe")).status_code, 422)
        self.assertEqual(self.c.delete(f"/api/storigen/marks/{j['marks'][0]['id']}", headers=self.H).status_code, 200); self.assertEqual(self.c.get("/api/storigen/state", headers=self.H).json()["state"], "on")
    def test_viewer_cannot_switch_but_can_read(self):
        self.c.post("/api/users", headers=self.H, json=dict(username="stoviewer", password="Strong-pass-2026", role="viewer"))
        VH = {"Authorization": "Bearer " + self.c.post("/api/auth/login", json=dict(username="stoviewer", password="Strong-pass-2026")).json()["token"]}
        self.assertEqual(self.set("on", H=VH).status_code, 403); self.assertEqual(self.c.get("/api/storigen/state", headers=VH).status_code, 200)
        self.assertEqual(self.c.get("/api/storigen/report").status_code, 401)
    def test_report_from_stored_measurements(self):
        from app.db import SessionLocal; from app.models import Device, Measurement, now
        did = str(uuid.uuid4())
        self.assertEqual(self.set("on", 100).status_code, 200); self.assertEqual(self.set("off", 50).status_code, 200)
        t = now()
        with SessionLocal() as db:
            db.add(Device(id=did, token_hash="x", name="central")); db.commit()
            for k in range(100):                                    # one reading every 30 s: 300 ms while ON, 40 ms while OFF
                ts = t - timedelta(minutes=100) + timedelta(seconds=30 * k * 2)
                db.add(Measurement(device_id=did, ts=ts, module="blazeapi", target="session", status="ok", metrics=json.dumps(dict(total_ms=300 if k < 50 else 40, connect_ms=2, ttfb_ms=20)), notes="[]"))
                db.add(Measurement(device_id=did, ts=ts, module="nas", target="Main", status="ok", metrics=json.dumps(dict(tcp_connect_ms=2, list_ms=500 if k < 50 else 30, read_mbps=20 if k < 50 else 200)), notes="[]"))
            db.commit()
        r = self.c.get("/api/storigen/report?hours=3", headers=self.H).json()
        self.assertEqual({g["group"]: g["code"] for g in r["groups"]}, {"Blaze": "on_slower", "NAS": "on_slower"})
        self.assertEqual(r["probes"][0]["on"]["median"], 300); self.assertEqual(r["probes"][0]["off"]["median"], 40); self.assertEqual(r["overall"]["code"], "on_slower")
        h = self.c.get("/api/storigen/report.html?hours=3", headers=self.H); self.assertIn("attachment", h.headers["content-disposition"]); self.assertTrue(h.text.startswith("<!doctype html>"))
        f = self.c.get("/api/storigen/report.html?hours=3&fragment=true", headers=self.H); self.assertNotIn("<html", f.text); self.assertIn("Storigen ON", f.text)
        at = (t - timedelta(minutes=75)).isoformat(); self.assertEqual(self.c.get("/api/timeline", params=dict(at=at), headers=self.H).json()["storigen"], "on")
    def test_probe_results_are_accepted_and_config_is_pushed(self):
        from app.config import settings
        with mock.patch.dict(os.environ, dict(BLAZE_BASE_URL="http://blaze.test", BLAZE_API_ENABLED="true", BLAZE_API_USERNAME="probe", BLAZE_API_PASSWORD_HASH="SECRETHASH")):
            settings.load(); t = settings.targets(); self.assertEqual(settings.intervals["blazeapi"], 10); self.assertEqual(t["blazeapi"]["paths"][0]["label"], "session"); self.assertNotIn("SECRETHASH", json.dumps(t))
        settings.load()
        did = str(uuid.uuid4()); rr = self.c.post("/api/agent/register", json=dict(device_id=did, name="PROBE-1", enroll_key=os.environ["PULSECHECK_ENROLL_KEY"], role="probe")); r = rr.json()
        res = self.c.post("/api/agent/results", headers={"X-Device-Id": did, "X-Device-Token": r["token"]}, json=dict(results=[dict(module="blazeapi", target="session", status="ok", metrics=dict(total_ms=35.2))]))
        self.assertEqual(res.status_code, 200); self.assertEqual(res.json()["stored"], 1)
        # the agent's own measurement time is kept when believable; a silly clock falls back to arrival time
        H = {"X-Device-Id": did, "X-Device-Token": r["token"]}; t0 = datetime.now(UTC)
        mk_ = lambda ts: dict(module="blazeapi", target="ts-test", status="ok", metrics=dict(total_ms=1.0), ts=ts)
        self.c.post("/api/agent/results", headers=H, json=dict(results=[mk_((t0 - timedelta(minutes=5)).isoformat()), mk_((t0 + timedelta(days=2)).isoformat()), mk_("garbage")]))
        from app.db import SessionLocal; from app.models import Measurement; from sqlalchemy import select
        with SessionLocal() as db: got = sorted(m.ts.replace(tzinfo=UTC) for m in db.scalars(select(Measurement).where(Measurement.target == "ts-test")))
        self.assertAlmostEqual((t0 - got[0]).total_seconds(), 300, delta=5); self.assertLess(abs((got[1] - t0).total_seconds()), 10); self.assertLess(abs((got[2] - t0).total_seconds()), 10)
    def test_dashboard_has_the_page(self):
        h = self.c.get("/").text; self.assertIn("Storigen Test", h); self.assertIn("pageStorigen", h)

if __name__ == "__main__": unittest.main()
