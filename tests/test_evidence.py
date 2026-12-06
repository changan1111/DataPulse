"""Evidence/moment tests use SIMULATED rows from tools/simulator.py only."""
import sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path[:0] = [str(ROOT / "server"), str(ROOT / "tools")]
import simulator as S
from app import evidence, moment
from app.reports import build_incident_pdf, build_pdf

def ev_for(scenario, area, team="Team X"):
    rows, start, end = S.timeline_rows(scenario)
    before = [r for r in rows if r["cycle"] < 20]; during = [r for r in rows if r["cycle"] >= 20]
    inc = dict(id=7, component="X", area=area, team=team, label="Likely cause", confidence="high", severity="critical", started_at=start, detected_at=start, recovered_at=end)
    return evidence.build(inc, during, before)

class Evidence(unittest.TestCase):
    def test_nas_storage_side(self):
        e = ev_for("nas_slowdown", "nas"); self.assertEqual(e["incident"]["duration_min"], 14)
        self.assertIn("connections to the NAS opened normally", e["findings"][0]); self.assertIn("slow serving files", e["findings"][0])
        keys = {m["key"]: m for m in e["affected"][0]["metrics"]}; self.assertTrue(keys["list_ms"]["elevated"] and keys["read_mbps"]["elevated"]); self.assertFalse(keys["tcp_connect_ms"]["elevated"])
        self.assertTrue(any("Blaze" in n for n in e["normal"])); self.assertTrue(any("Internet" in n for n in e["normal"])); self.assertTrue(any("gateway" in n for n in e["normal"]))
    def test_blaze_vendor_gets_phase_evidence(self):
        e = ev_for("blaze_slowdown", "blaze"); self.assertIn("first answer", e["findings"][0]); self.assertIn("application or its backend", e["findings"][0]); self.assertTrue(any("NAS" in n for n in e["normal"]))
    def test_internet_isp_evidence(self):
        e = ev_for("internet_outage", "internet"); self.assertIn("every internet test failed", e["findings"][0]); self.assertTrue(any("gateway" in n for n in e["normal"]))
    def test_segment_issue_is_network_path(self):
        e = ev_for("segment_issue", "network"); t = " ".join(e["findings"]); self.assertIn("Blaze", t); self.assertIn("NAS", t); self.assertIn("network path", t)  # evidence comes from NAS/Blaze figures
    def test_message_is_ready_to_send(self):
        m = ev_for("nas_slowdown", "nas", "Storage team")["message"]
        for part in ("Hello Storage team", "When:", "What we measured", "For comparison", "Full evidence report attached"): self.assertIn(part, m)
    def test_single_machine_limit_stated(self):
        rows, start, end = S.timeline_rows("nas_slowdown", n=1); inc = dict(id=1, component="X", area="nas", team="T", label="Likely cause", confidence="medium", severity="critical", started_at=start, detected_at=start, recovered_at=None)
        e = evidence.build(inc, [r for r in rows if r["cycle"] >= 20], [r for r in rows if r["cycle"] < 20]); self.assertIn("one location", e["limit"]); self.assertIn("still ongoing", e["message"])
    def test_no_history_does_not_invent_normals(self):
        rows, start, _ = S.timeline_rows("nas_slowdown"); inc = dict(id=1, component="X", area="nas", team="T", label="Likely cause", confidence="low", severity="warning", started_at=start, detected_at=start, recovered_at=None)
        e = evidence.build(inc, [r for r in rows if r["cycle"] >= 20], []); self.assertTrue(all(m["before"] is None and not m["elevated"] for m in e["affected"][0]["metrics"]))
    def test_pdf(self): p = build_incident_pdf(ev_for("nas_slowdown", "nas")); self.assertTrue(p.startswith(b"%PDF") and len(p) > 2000)

class Moment(unittest.TestCase):
    def test_components_at(self):
        rows, start, _ = S.timeline_rows("nas_slowdown"); during = [r for r in rows if r["cycle"] >= 22]
        c = {x["label"]: x for x in moment.components_at(during)}; self.assertEqual(c["NAS 'Main NAS'"]["worst"], "degraded"); self.assertEqual(c["Blaze"]["worst"], "ok")
        self.assertGreater(c["NAS 'Main NAS'"]["medians"]["list_ms"], 500); self.assertNotIn("SIM", str(c.keys()))
    def test_pdf_for_moment(self):
        comps = moment.components_at([r for r in S.timeline_rows("blaze_slowdown")[0] if r["cycle"] >= 22])
        p = build_pdf(dict(id="-", title="Point-in-time diagnosis", status="as of 2026-12-01", created_at="x", created_by="admin", summary=dict(headline="h", findings=[], devices=[], components=comps)))
        self.assertTrue(p.startswith(b"%PDF"))

if __name__ == "__main__": unittest.main()
