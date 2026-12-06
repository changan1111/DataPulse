"""Builds sample/PulseCheck_Sample.html (standalone, double-click to open) and a sample evidence PDF.
Inputs are SIMULATED (tools/simulator.py); the diagnosis, evidence and messages are produced by the REAL engine code."""
import html, sys
from collections import defaultdict
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path[:0] = [str(ROOT / "server"), str(ROOT / "tools")]
import simulator as S
from app import evidence, moment
from app.snapshot import Row, build_devices
from app.correlate import correlate
from app.incidents import area_of, fingerprint
from app.reports import build_incident_pdf

TEAMS = dict(nas="Storage team (sample)", network="Network team (sample)", internet="Internet provider (sample)", blaze="Blaze vendor support (sample)", workstation="Desktop support (sample)", app="Application owner (sample)", unknown="IT operations (sample)")
CASES = [("nas_slowdown", "NAS is slow", "Editors: “Everything on the NAS is crawling.”", None),
         ("blaze_slowdown", "Blaze is slow", "Editors: “Blaze takes forever to open stories.”", "ongoing"),
         ("internet_outage", "Internet is down", "Editors: “Web and cloud tools are not loading.”", None),
         ("single_workstation", "One editor is slow", "One editor: “My machine is slow, everyone else is fine.”", None),
         ("segment_issue", "One room is slow", "Editors in Studio B: “NAS and Blaze are both slow here.”", None)]
CSS = """body{margin:0;background:#0b1426;color:#e6ecf8;font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif}main{max-width:980px;margin:auto;padding:18px}
.ban{background:#5a1f1f;border:2px solid #ef5b5b;border-radius:8px;padding:12px;font-weight:600;margin-bottom:14px}.card{background:#111d36;border:1px solid #1e2e50;border-radius:8px;padding:14px;margin:10px 0}
.tabs{display:flex;gap:6px;flex-wrap:wrap;margin:12px 0}.tabs button{background:#111d36;color:#e6ecf8;border:1px solid #1e2e50;border-radius:6px;padding:8px 12px;cursor:pointer}.tabs button.on{background:#4f8cff;border-color:#4f8cff}
.sec{display:none}.sec.on{display:block}h2{margin:18px 0 6px}h3{margin:12px 0 4px}table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:6px 8px;border-bottom:1px solid #1e2e50;text-align:left}th{color:#8fa0c2}
.mu{color:#8fa0c2;font-size:13px}.bad{color:#f5b942;font-weight:600}.tag{display:inline-block;border-radius:4px;padding:1px 7px;font-size:12px;background:#1a2744}pre{white-space:pre-wrap;background:#0a1122;border:1px solid #1e2e50;border-radius:6px;padding:10px;font:13px/1.45 ui-monospace,Menlo,Consolas,monospace}
@media print{body{background:#fff;color:#000}.sec{display:block!important}.tabs{display:none}.card,pre{border-color:#999;background:#fff}}"""
JS = "function t(i){document.querySelectorAll('.sec').forEach((s,j)=>s.classList.toggle('on',i==j));document.querySelectorAll('.tabs button').forEach((b,j)=>b.classList.toggle('on',i==j))}t(0)"
E = html.escape

def analyse(scenario, ongoing):
    rows, start, end = S.timeline_rows(scenario); n = 10
    series, devs = defaultdict(list), [dict(id=f"d{i}", name=S.NAME.format(i + 1), ip=S.IP.format(seg=S.segment(i, n), host=10 + i), status="online") for i in range(n)]
    for r in sorted(rows, key=lambda r: r["cycle"]): series[(f"d{[x['name'] for x in devs].index(r['device'])}", r["module"], r["target"])].insert(0, Row(r["ts"], r["status"], r["metrics"], r["notes"], None))
    ds = build_devices(devs, series, {}, dict(n=3, w=3, factor=2.0, min_samples=30)); fs = correlate(ds)
    for f in fs: f["area"] = area_of(f); f["team"] = TEAMS[f["area"]]
    f = fs[0]; inc = dict(id=1, component=f["component"], area=f["area"], team=f["team"], label=f["label"], confidence=f["confidence"], severity=f["severity"],
                          started_at=start, detected_at=start, recovered_at=None if ongoing else end)
    ev = evidence.build(inc, [r for r in rows if r["cycle"] >= 20], [r for r in rows if r["cycle"] < 20])
    return f, ev, moment.components_at([r for r in rows if 22 <= r["cycle"] <= 26]), rows

def tab_html(ev):
    def t(x): return f"<h3>{E(x['label'])} <span class='mu'>{x['samples']} checks · {x['ok_pct']}% OK · {x['failed']} failed</span></h3><table><tr><th>Measurement</th><th>Normal (before)</th><th>During (median)</th><th>Worst</th><th></th></tr>" + "".join(
        f"<tr><td>{E(m['label'])}</td><td>{'–' if m['before'] is None else m['before']}</td><td>{m['during']}</td><td>{m['worst']}</td><td class='bad'>{'ELEVATED' if m['elevated'] else ''}</td></tr>" for m in x["metrics"]) + "</table>"
    return "".join(t(x) for x in ev["affected"]) + "<h3>Other components (same period)</h3>" + "".join(t(x) for x in ev["other"])

def build(out_dir=None):
    out = Path(out_dir or ROOT / "sample"); out.mkdir(parents=True, exist_ok=True); tabs, secs, pdf_path = [], [], None
    for i, (sc, title, says, ongoing) in enumerate(CASES):
        f, ev, comps, _ = analyse(sc, ongoing); inc = ev["incident"]; tabs.append(f"<button onclick='t({i})'>{E(title)}</button>")
        fnd = "".join(f"<li>{E(x)}</li>" for x in ev["findings"]) or "<li>No single metric stood out against its normal level.</li>"
        nor = "".join(f"<li>{E(x)}</li>" for x in ev["normal"]); also = "".join(f"<li>{E(x)}</li>" for x in ev["also"])
        crow = "".join(f"<tr><td>{E(c['label'])}</td><td>{c['worst']}</td><td>{c['ok']} / {c['degraded']} / {c['failed']}</td><td class='mu'>{E(', '.join(f'{k}={v}' for k, v in c['medians'].items()))}</td></tr>" for c in comps)
        secs.append(f"""<div class="sec"><div class="card"><b>What people say</b><br>{E(says)}</div>
<h2>1 · What PulseCheck says</h2><div class="card"><span class="tag">{E(f['label'])}</span> <span class="tag">confidence {E(f['confidence'])}</span> <span class="tag">{E(f['severity'])}</span><h3>{E(f['component'])}</h3>
<div>Responsible team: <b>{E(f['team'])}</b> · {f['affected_count']} of {f['total_reporting']} workstations affected</div><ul>{''.join(f"<li><span class='mu'>[{E(e['label'])}]</span> {E(e['text'])}</li>" for e in f['evidence'])}</ul><div><b>Next action:</b> {E(f['recommended_action'])}</div></div>
<h2>2 · Evidence to hand to the team</h2><div class="card"><b>What was measured</b><ul>{fnd}</ul>{'<b>Normal at the same time (ruling other areas out)</b><ul>' + nor + '</ul>' if nor else ''}{'<b>Other components also affected</b><ul>' + also + '</ul>' if also else ''}</div>
<div class="card">{tab_html(ev)}</div><h2>3 · Message ready to send</h2><pre>{E(ev['message'])}</pre>
<h2>4 · “What was happening at that time?” lookup (14:52–14:56)</h2><div class="card"><table><tr><th>Component</th><th>Worst status</th><th>Checks ok / degraded / failed</th><th>Typical values</th></tr>{crow}</table></div></div>""")
        if sc == "nas_slowdown":
            inc2 = dict(inc, component="SAMPLE (simulated data) – " + inc["component"]); pdf_path = out / "PulseCheck_Sample_Incident_Evidence.pdf"
            pdf_path.write_bytes(build_incident_pdf(evidence.build(inc2, [r for r in analyse(sc, None)[3] if r["cycle"] >= 20], [r for r in analyse(sc, None)[3] if r["cycle"] < 20])))
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>PulseCheck – SAMPLE (simulated data)</title><style>{CSS}</style></head><body><main>
<div class="ban">SAMPLE – SIMULATED DATA. Nothing on this page was measured in your newsroom. The numbers are generated by a simulator; the diagnosis, evidence and messages are produced by the real PulseCheck engine.</div>
<h1>Newsroom PulseCheck – what you get when someone says “it’s slow”</h1><p class="mu">Pick a situation. Each shows the diagnosis, the responsible team, the evidence to hand over, the message to send, and the look-back for a given time.</p>
<div class="tabs">{''.join(tabs)}</div>{''.join(secs)}<p class="mu">Labels: <i>Confirmed measurement</i> = directly measured · <i>Likely/Possible cause</i> = inference from measurements · <i>Insufficient evidence</i> = not enough data. PulseCheck cannot see inside the NAS, Blaze or a provider’s network.</p></main><script>{JS}</script></body></html>"""
    (out / "PulseCheck_Sample.html").write_text(page, encoding="utf-8"); return out / "PulseCheck_Sample.html", pdf_path

if __name__ == "__main__": print("\n".join(str(p) for p in build()))
