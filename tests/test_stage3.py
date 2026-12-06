"""Scenario fixtures below are SIMULATED INPUTS used only to test the logic. They are never written to a database."""
import sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT / "server"))
from app.baseline import make_baseline, deviations, effective_statuses, moving_avg
from app.snapshot import Row, build_devices, series_state, comp_key
from app.correlate import correlate, summarize, segment_of, parse_segments
from app.reports import build_pdf

def comp(state="ok", keys=(), metrics=None, since=None, notes=()):
    return dict(state=state, bad_keys=list(keys), metrics=metrics or {}, since=since, notes=list(notes), error=None)
def dev(i, seg=1, **c):
    base = dict(gateway=comp(), internet=comp(), **{"nas:Main": comp()}, blaze=comp(), workstation=comp())
    base.update(c); return dict(id=f"d{i}", name=f"ED-{i:02d}", ip=f"10.0.{seg}.{i}", components=base)
BADN = lambda keys=("list_ms", "read_mbps"): comp("degraded", keys, {"list_ms": 900, "read_mbps": 10}, "2026-01-01T10:00:00+00:00")
find = lambda fs, text: [f for f in fs if text in f["component"]]

class Baseline(unittest.TestCase):
    def test_make_and_deviation(self):
        b = {"read_mbps": make_baseline([100] * 40)}; self.assertEqual(b["read_mbps"]["median"], 100)
        self.assertTrue(deviations({"read_mbps": 40}, b)); self.assertFalse(deviations({"read_mbps": 80}, b))
    def test_learning_period_no_deviation(self): self.assertFalse(deviations({"read_mbps": 1}, {"read_mbps": make_baseline([100] * 5)}))
    def test_floor_ignores_tiny_changes(self): self.assertFalse(deviations({"stat_ms": 6}, {"stat_ms": make_baseline([2] * 50)}))
    def test_loss_from_zero_baseline(self): self.assertTrue(deviations({"loss_pct": 20}, {"loss_pct": make_baseline([0] * 50)}))
    def test_moving_average_smooths_one_spike(self):
        base = {"list_ms": make_baseline([50] * 50)}
        rows = [("ok", {"list_ms": 300}), ("ok", {"list_ms": 50}), ("ok", {"list_ms": 50})]  # MA = 133 -> still > 2x? 133>100 and diff>40
        self.assertEqual(effective_statuses(rows, base, 2.0, 30, 3)[0][0], "degraded")
        rows = [("ok", {"list_ms": 120}), ("ok", {"list_ms": 50}), ("ok", {"list_ms": 50})]  # MA = 73 -> ok
        self.assertEqual(effective_statuses(rows, base, 2.0, 30, 3)[0][0], "ok")
    def test_failed_stays_failed(self): self.assertEqual(effective_statuses([("failed", {})], {"x": {}}, 2, 30)[0][0], "failed")

class Snapshot(unittest.TestCase):
    cfg = dict(n=3, w=3, factor=2.0, min_samples=30)
    def rows(self, sts, m=None): return [Row(f"t{i}", s, m or {}, [], None) for i, s in enumerate(sts)]
    def test_single_failure_is_not_affected(self): self.assertEqual(series_state(self.rows(["failed", "ok", "ok"]), None, self.cfg)["state"], "suspect")
    def test_sustained_and_since(self):
        s = series_state(self.rows(["degraded"] * 3 + ["ok"]), None, self.cfg); self.assertEqual((s["state"], s["since"]), ("degraded", "t2"))
    def test_immediate_mode_for_on_demand_runs(self): self.assertEqual(series_state(self.rows(["failed", "ok"]), None, self.cfg, immediate=True)["state"], "failed")
    def test_baseline_makes_ok_degraded(self):
        base = {"read_mbps": make_baseline([100] * 50)}
        self.assertEqual(series_state(self.rows(["ok"] * 4, {"read_mbps": 10}), base, self.cfg)["state"], "degraded")
    def test_build_devices_skips_offline_and_maps_keys(self):
        series = {("a", "nas", "Main"): self.rows(["ok"] * 3), ("a", "internet", "dns:x"): self.rows(["ok"]), ("a", "lan", "gateway"): self.rows(["ok"])}
        out = build_devices([dict(id="a", name="A", ip="10.0.0.1", status="online"), dict(id="b", name="B", status="offline")], series, {}, self.cfg)
        self.assertEqual(len(out), 1); self.assertEqual(sorted(out[0]["components"]), ["gateway", "nas:Main"]); self.assertIsNone(comp_key("nas", "module"))
    def test_notes_give_bad_keys(self):
        r = [Row("t", "degraded", {"host_reachable": True}, ["read_mbps=12 vs limit 50"], None)] * 3
        self.assertIn("read_mbps", series_state(r, None, self.cfg)["bad_keys"])

class Correlation(unittest.TestCase):
    def test_example1_shared_nas(self):
        ds = [dev(i, **{"nas:Main": BADN()}) if i <= 18 else dev(i) for i in range(1, 21)]
        f = correlate(ds)[0]; self.assertIn("NAS storage", f["component"]); self.assertEqual((f["label"], f["affected_count"], f["total_reporting"]), ("Likely cause", 18, 20))
        self.assertEqual(f["confidence"], "high"); self.assertTrue(any("LAN gateway normal" in e["text"] for e in f["evidence"])); self.assertEqual(f["first_detected"], "2026-01-01T10:00:00+00:00")
    def test_example2_blaze(self):
        ds = [dev(i, blaze=comp("degraded", ["total_ms"], {"total_ms": 5000})) for i in range(1, 9)]
        fs = correlate(ds); self.assertEqual(len(fs), 1); self.assertIn("Blaze", fs[0]["component"]); self.assertTrue(any("NAS" in e["text"] and "normal" in e["text"] for e in fs[0]["evidence"]))
    def test_example3_single_workstation(self):
        ds = [dev(i) for i in range(2, 9)] + [dev(1, **{"nas:Main": BADN()}, workstation=comp("degraded", notes=["CPU 98% > 90%"]))]
        fs = correlate(ds); self.assertEqual(len(fs), 1); self.assertEqual(fs[0]["component"], "Workstation ED-01"); self.assertEqual(fs[0]["label"], "Likely cause")
        self.assertTrue(any("CPU 98%" in e["text"] for e in fs[0]["evidence"]))
    def test_example3b_single_without_resource_explanation_is_only_possible(self):
        ds = [dev(i) for i in range(2, 9)] + [dev(1, **{"nas:Main": BADN()})]
        self.assertEqual(correlate(ds)[0]["label"], "Possible cause")
    def test_example4_segment(self):
        bad = lambda: dict(**{"nas:Main": BADN()}, blaze=comp("degraded", ["total_ms"], {"total_ms": 4000}, "2026-01-01T11:00:00+00:00"))
        ds = [dev(i, seg=1) for i in range(1, 11)] + [dev(i, seg=2, **bad()) for i in range(11, 21)]
        fs = correlate(ds); self.assertEqual(len(fs), 1); f = fs[0]
        self.assertIn("segment 10.0.2.0/24", f["component"]); self.assertEqual(f["affected_count"], 10); self.assertEqual(sorted(f["keys"]), ["blaze", "nas:Main"])
    def test_named_segments(self):
        segs = parse_segments("Studio=10.0.2.0/24"); self.assertEqual(segment_of("10.0.2.5", 24, segs), "Studio")
    def test_internet_outage_with_normal_gateway(self):
        ds = [dev(i, internet=comp("failed", [], {}, "2026-01-01T09:00:00+00:00")) for i in range(1, 7)]
        f = correlate(ds)[0]; self.assertIn("Internet", f["component"]); self.assertEqual((f["label"], f["severity"]), ("Likely cause", "critical"))
    def test_gateway_problem_absorbs_downstream(self):
        ds = [dev(i, gateway=comp("degraded", ["latency_ms"]), **{"nas:Main": BADN()}) for i in range(1, 9)]
        fs = correlate(ds); self.assertEqual(len(fs), 1); self.assertIn("Local network", fs[0]["component"]); self.assertIn("nas:Main", fs[0]["keys"])
    def test_insufficient_evidence_with_few_workstations(self):
        fs = correlate([dev(1, **{"nas:Main": BADN()}), dev(2)]); self.assertEqual(fs[0]["label"], "Insufficient evidence"); self.assertEqual(fs[0]["confidence"], "low")
    def test_transient_suspect_creates_no_finding(self):
        self.assertEqual(correlate([dev(i, **{"nas:Main": comp("suspect")}) for i in range(1, 8)]), [])
    def test_all_healthy_and_empty(self):
        ds = [dev(i) for i in range(1, 5)]; self.assertIn("No active problems", summarize([], ds)["headline"])
        self.assertIn("Insufficient evidence", summarize([], [])["headline"])
    def test_recovery_clears_finding(self):
        bad = [dev(i, **{"nas:Main": BADN()}) for i in range(1, 8)]; self.assertTrue(correlate(bad))
        self.assertEqual(correlate([dev(i) for i in range(1, 8)]), [])
    def test_nas_network_path_classification(self):
        net = comp("degraded", ["tcp_connect_ms"], {"tcp_connect_ms": 400})
        f = correlate([dev(i, **{"nas:Main": net}) for i in range(1, 8)])[0]; self.assertIn("Network path to NAS", f["component"])

class Report(unittest.TestCase):
    def test_pdf(self):
        ds = [dev(i, **{"nas:Main": BADN()}) for i in range(1, 8)]; fs = correlate(ds)
        run = dict(id=7, status="complete", created_at="now", created_by="admin", summary=dict(headline=summarize(fs, ds)["headline"], findings=fs,
              devices=[dict(name="ED-01", results=[dict(module="nas", target="Main", status="degraded", metrics={"list_ms": 900.0}, notes=["slow"], error=None, deviations=[dict(key="list_ms", current=900, baseline=50)])])]))
        pdf = build_pdf(run); self.assertTrue(pdf.startswith(b"%PDF")); self.assertGreater(len(pdf), 1500)

if __name__ == "__main__": unittest.main()

class SingleMachine(unittest.TestCase):
    """One-machine install: components of a single probe are compared with each other. SIMULATED inputs."""
    def one(self, **c): return [dev(1, **c)]
    def test_healthy(self): self.assertEqual(correlate(self.one()), [])
    def test_nas_only_slow(self):
        f = correlate(self.one(**{"nas:Main": comp("degraded", ["list_ms", "read_mbps"], {"list_ms": 900})}))[0]
        self.assertIn("NAS storage", f["component"]); self.assertEqual((f["label"], f["confidence"]), ("Likely cause", "medium"))
        self.assertTrue(any("one location" in e["text"] for e in f["evidence"])); self.assertTrue(any("LAN gateway is normal" in e["text"] for e in f["evidence"]))
    def test_never_high_confidence(self): self.assertNotEqual(correlate(self.one(blaze=comp("failed")))[0]["confidence"], "high")
    def test_blaze_application_vs_network(self):
        a = correlate(self.one(blaze=comp("degraded", ["ttfb_ms", "total_ms"])))[0]; self.assertEqual(a["component"], "Blaze application or backend")
        n = correlate(self.one(blaze=comp("degraded", ["connect_ms"])))[0]; self.assertEqual(n["component"], "Network path to Blaze")
    def test_nas_network_path(self): self.assertIn("Network path", correlate(self.one(**{"nas:Main": comp("degraded", ["tcp_connect_ms"])}))[0]["component"])
    def test_gateway_absorbs_downstream(self):
        fs = correlate(self.one(gateway=comp("degraded", ["latency_ms"]), **{"nas:Main": BADN()})); self.assertEqual(len(fs), 1); self.assertIn("Local network", fs[0]["component"])
    def test_internet_with_normal_gateway(self):
        f = correlate(self.one(internet=comp("failed")))[0]; self.assertIn("Internet", f["component"]); self.assertEqual(f["label"], "Likely cause")
    def test_busy_probe_machine_lowers_trust(self):
        f = correlate(self.one(workstation=comp("degraded", notes=["CPU 99% > 90%"]), **{"nas:Main": BADN()}))[0]
        self.assertEqual((f["label"], f["confidence"]), ("Possible cause", "low")); self.assertIn("own load", f["component"])
    def test_few_comparators_is_only_possible(self):
        d = dict(id="d1", name="P", ip="10.0.1.1", components={"nas:Main": BADN()}); self.assertEqual(correlate([d])[0]["label"], "Possible cause")
