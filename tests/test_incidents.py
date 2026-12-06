"""Lifecycle/alert tests use SIMULATED findings only; nothing here touches a database."""
import os, sys, socket, threading, unittest, json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT / "server"))
from app.incidents import area_of, fingerprint, evaluate, detection_method
from app.alerts import dispatch, message
from app.correlate import correlate
from tests.test_stage3 import dev, comp, BADN

CFG = dict(open_after=2, recover_after=3)
def F(component, keys, label="Likely cause", severity="warning", devs=("ED-01",)):
    f = dict(component=component, keys=keys, label=label, severity=severity, affected_devices=list(devs)); f["fingerprint"] = fingerprint(f); return f
INC = dict(label="Likely cause", component="NAS storage / server – NAS 'Main'", severity="critical", peak_severity="critical", team="Storage team", affected_count=18,
           total_reporting=20, started_at="2026-01-01T10:00Z", detection_method="Consecutive failed checks", confidence="high",
           evidence=[dict(label="Confirmed measurement", text="18 of 20 degraded")], recommended_action="Check RAID")

class Areas(unittest.TestCase):
    def test_responsibility_mapping(self):
        self.assertEqual(area_of(F("NAS storage / server – NAS 'M'", ["nas:M"])), "nas")
        self.assertEqual(area_of(F("Network path to NAS 'M'", ["nas:M"])), "network")  # slow path = network team
        self.assertEqual(area_of(F("Blaze application or backend", ["blaze"])), "blaze")
        self.assertEqual(area_of(F("Network path to Blaze", ["blaze"])), "network")
        self.assertEqual(area_of(F("Internet connectivity / upstream provider", ["internet"])), "internet")
        self.assertEqual(area_of(F("Local network (gateway / core switching)", ["gateway", "nas:M"])), "network")
        self.assertEqual(area_of(F("Workstation ED-01", ["nas:M", "workstation"])), "workstation")
        self.assertEqual(area_of(F("Unclear: ED-01", ["nas:M"])), "unknown")
    def test_engine_output_maps_to_teams(self):
        f = correlate([dev(i, **{"nas:Main": BADN()}) for i in range(1, 8)])[0]; self.assertEqual(area_of(f), "nas")
    def test_fingerprint_stable_when_downstream_changes(self):
        self.assertEqual(F("Local network (gateway / core switching)", ["gateway"])["fingerprint"], F("Local network (gateway / core switching)", ["gateway", "nas:M", "blaze"])["fingerprint"])
    def test_detection_method(self):
        f = F("NAS", ["nas:Main"]); d = [dict(name="ED-01", components={"nas:Main": dict(state="degraded", deviations=[dict(key="list_ms")])})]
        self.assertIn("baseline", detection_method(f, d)); d[0]["components"]["nas:Main"] = dict(state="failed", deviations=[]); self.assertIn("failed", detection_method(f, d))

class Lifecycle(unittest.TestCase):
    def test_opens_only_after_persistence(self):
        f = F("NAS storage", ["nas:M"]); a, p = evaluate([], [f], {}, CFG); self.assertEqual(a, []); self.assertEqual(p, {f["fingerprint"]: 1})
        a, p = evaluate([], [f], p, CFG); self.assertEqual(a[0][0], "open")
    def test_flapping_never_opens(self):
        f = F("NAS storage", ["nas:M"]); _, p = evaluate([], [f], {}, CFG); a, p = evaluate([], [], p, CFG); self.assertEqual((a, p), ([], {}))
        a, p = evaluate([], [f], p, CFG); self.assertEqual(a, [])
    def test_update_then_recover_after_consecutive_clear(self):
        f = F("NAS storage", ["nas:M"]); inc = [dict(id=1, fingerprint=f["fingerprint"], clear_count=0)]
        self.assertEqual(evaluate(inc, [f], {}, CFG)[0][0][0], "update")
        self.assertEqual(evaluate(inc, [], {}, CFG)[0], [("clear_tick", 1, 1)])
        inc[0]["clear_count"] = 2; self.assertEqual(evaluate(inc, [], {}, CFG)[0], [("resolve", 1, None)])
    def test_insufficient_or_info_never_open_incidents(self):
        self.assertEqual(evaluate([], [F("Unclear: X", ["nas:M"], "Insufficient evidence")], {"unclear": 5}, CFG)[0], [])
        self.assertEqual(evaluate([], [F("Workstation X", ["workstation"], severity="info")], {}, CFG)[0], [])
    def test_separate_incidents_per_cause(self):
        a, _ = evaluate([], [F("NAS storage", ["nas:M"]), F("Blaze application or backend", ["blaze"])], {"nas:nas:M": 1, "blaze:blaze": 1}, CFG)
        self.assertEqual(sorted(x[0] for x in a), ["open", "open"])

class Hook(BaseHTTPRequestHandler):
    got = []
    def do_POST(self):
        Hook.got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"])))); self.send_response(200); self.end_headers()
    def log_message(self, *a): pass

def fake_smtp(box):
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    def run():
        c, _ = srv.accept(); f = c.makefile("rwb"); w = lambda s: (f.write((s + "\r\n").encode()), f.flush()); w("220 ok")
        while True:
            l = f.readline().decode()
            if not l: break
            u = l.upper()
            if u.startswith("EHLO") or u.startswith("HELO"): w("250 ok")
            elif u.startswith("DATA"):
                w("354 go"); d = b""
                while not d.endswith(b"\r\n.\r\n"): d += f.readline()
                box.append(d.decode()); w("250 queued")
            elif u.startswith("QUIT"): w("221 bye"); break
            else: w("250 ok")
        c.close()
    threading.Thread(target=run, daemon=True).start(); return srv.getsockname()[1]

class Alerts(unittest.TestCase):
    def cfg(self, **kw): return {**dict(min_severity="warning", on_recovery=True, email_to=[], webhook="", smtp_host="", smtp_port=25, smtp_user="", smtp_password="", sender="pc@x", starttls=False), **kw}
    def test_message_names_team_and_evidence(self):
        s, b = message(INC, "opened"); self.assertIn("Storage team", b); self.assertIn("18 of 20", b); self.assertIn("Check RAID", b)
    def test_webhook_and_email_delivered_with_team_address(self):
        srv = HTTPServer(("127.0.0.1", 0), Hook); threading.Thread(target=srv.serve_forever, daemon=True).start(); box = []
        res = dispatch(self.cfg(webhook=f"http://127.0.0.1:{srv.server_port}/h", smtp_host="127.0.0.1", smtp_port=fake_smtp(box), email_to=["it@x"]), INC, "opened", "storage@x")
        srv.shutdown(); self.assertTrue(all(r["ok"] for r in res), res); self.assertEqual(len(res), 2)
        self.assertIn("Storage team", Hook.got[0]["text"]); self.assertIn("storage@x", box[0]); self.assertIn("it@x", box[0])
    def test_failure_is_reported_not_raised(self):
        r = dispatch(self.cfg(webhook="http://127.0.0.1:1/x"), INC, "opened"); self.assertFalse(r[0]["ok"]); self.assertTrue(r[0]["error"])
    def test_severity_filter_and_recovery_switch(self):
        w = dict(INC, severity="warning", peak_severity="warning")
        self.assertEqual(dispatch(self.cfg(min_severity="critical", webhook="http://127.0.0.1:1/x"), w, "opened"), [])
        self.assertEqual(dispatch(self.cfg(on_recovery=False, webhook="http://127.0.0.1:1/x"), INC, "recovered"), [])
    def test_recovery_uses_peak_severity(self):
        w = dict(INC, severity="warning", peak_severity="critical"); self.assertTrue(dispatch(self.cfg(min_severity="critical", webhook="http://127.0.0.1:1/x"), w, "recovered"))

class TeamConfig(unittest.TestCase):
    def test_teams_from_env(self):
        os.environ.update(PULSECHECK_ENV="/nonexistent", TEAM_NAS="Storage Ops", TEAM_NAS_EMAIL="s@x")
        from app.config import settings; settings.load(); self.assertEqual(settings.teams["nas"], dict(name="Storage Ops", email="s@x")); self.assertEqual(settings.teams["blaze"]["name"], "Blaze NRCS administrators")
        os.environ.pop("TEAM_NAS"); os.environ.pop("TEAM_NAS_EMAIL"); settings.load()

if __name__ == "__main__": unittest.main()
