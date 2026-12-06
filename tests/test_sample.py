import re, sys, tempfile, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path[:0] = [str(ROOT / "server"), str(ROOT / "tools")]
import make_sample

class Sample(unittest.TestCase):
    def test_sample_is_standalone_and_clearly_simulated(self):
        h, p = make_sample.build(tempfile.mkdtemp()); t = h.read_text(encoding="utf-8")
        self.assertIn("SAMPLE – SIMULATED DATA", t); self.assertFalse(re.search(r"(src|href)=[\"']https?:", t)); self.assertNotIn("<script src", t)
        for label in ("NAS is slow", "Blaze is slow", "Internet is down", "One editor is slow", "One room is slow"): self.assertIn(label, t)
        for team in ("Storage team (sample)", "Blaze vendor support (sample)", "Internet provider (sample)", "Network team (sample)"): self.assertIn(team, t)
        self.assertIn("Message ready to send", t); self.assertTrue(p.read_bytes().startswith(b"%PDF"))
    def test_each_case_names_the_expected_area(self):
        for sc, area in (("nas_slowdown", "nas"), ("blaze_slowdown", "blaze"), ("internet_outage", "internet"), ("single_workstation", "workstation"), ("segment_issue", "network")):
            self.assertEqual(make_sample.analyse(sc, None)[0]["area"], area, sc)
if __name__ == "__main__": unittest.main()
