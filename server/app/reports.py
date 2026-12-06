"""PDF diagnostic report (reportlab)."""
import io
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from xml.sax.saxutils import escape as e

def build_pdf(run):
    buf, ss = io.BytesIO(), getSampleStyleSheet()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36, title=f"PulseCheck diagnostic #{run['id']}")
    s = run.get("summary") or {}
    P = lambda t, st="BodyText": Paragraph(t, ss[st])
    out = [P("Newsroom PulseCheck – " + run.get("title", "Diagnostic Report"), "Title"),
           P(f"{'Run #' + str(run['id']) + ' · ' if run.get('title') is None else ''}started {e(str(run.get('created_at', '')))} · by {e(str(run.get('created_by', '')))} · status {e(run['status'])}"),
           Spacer(1, 8), P("Diagnosis", "Heading2"), P(e(s.get("headline", "No diagnosis available (run not finished)."))),
           P("All values are measured by the workstation agents. Labels: <i>Confirmed measurement</i> = directly measured; <i>Likely cause</i> / <i>Possible cause</i> = inference from measurements; <i>Insufficient evidence</i> = not enough data to decide.", "Italic")]
    for f in s.get("findings", []):
        out += [Spacer(1, 6), P(f"<b>{e(f['label'])}</b> – {e(f['component'])} · confidence {e(f['confidence'])} · severity {e(f['severity'])}", "Heading3"),
                P(f"Affected workstations: {f['affected_count']} of {f['total_reporting']} · first detected: {e(str(f.get('first_detected') or 'unknown'))} · status {e(f['status'])}")]
        out.append(P(f"Responsible team: <b>{e(str(f.get('team', 'IT operations')))}</b>"))
        out += [P(f"• [{e(x['label'])}] {e(x['text'])}") for x in f["evidence"]]
        out.append(P(f"<b>Recommended next action:</b> {e(f['recommended_action'])}"))
    if s.get("components"):
        rows = [["Component", "Status", "Checks (ok/degraded/failed)", "Typical values in this window"]]
        for c in s["components"]: rows.append([P(e(c["label"])), c["worst"], f"{c['ok']}/{c['degraded']}/{c['failed']}", P(e(", ".join(f"{k}={v}" for k, v in c["medians"].items())))])
        t = Table(rows, colWidths=[140, 60, 100, 230], repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b1426")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.3, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("FONTSIZE", (0, 0), (-1, -1), 7)]))
        out += [Spacer(1, 8), P("Component status in this window", "Heading3"), t]
    for d in s.get("devices", []):
        out += [Spacer(1, 10), P(f"Workstation {e(d['name'])}" + (f" – {e(d['error'])}" if d.get("error") else ""), "Heading3")]
        rows = [["Module", "Target", "Status", "Key measurements", "Vs baseline / notes"]]
        for r in d.get("results", []):
            met = ", ".join(f"{k}={v}" for k, v in r["metrics"].items() if isinstance(v, (int, float)) and not isinstance(v, bool))[:140]
            note = "; ".join([f"{x['key']} {x['current']} vs {x['baseline']}" for x in r.get("deviations", [])] + r.get("notes", []) + ([r["error"]] if r.get("error") else []))[:200]
            rows.append([P(e(r["module"])), P(e(r["target"][:40])), r["status"], P(e(met)), P(e(note))])
        if len(rows) > 1:
            t = Table(rows, colWidths=[55, 90, 55, 170, 160], repeatRows=1)
            t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b1426")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                                   ("GRID", (0, 0), (-1, -1), 0.3, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("FONTSIZE", (0, 0), (-1, -1), 7)]))
            out.append(t)
    doc.build(out); return buf.getvalue()


def build_incident_pdf(ev):
    """One-to-two page evidence report for a NAS team / vendor / ISP."""
    buf, ss = io.BytesIO(), getSampleStyleSheet(); inc = ev["incident"]
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36, title=f"PulseCheck incident evidence #{inc['id']}")
    P = lambda t, st="BodyText": Paragraph(t, ss[st])
    out = [P("Newsroom PulseCheck – Incident evidence report", "Title"),
           P(f"Incident #{e(str(inc['id']))} · <b>{e(inc['label'])}</b>: {e(inc['component'])} · confidence {e(inc['confidence'])} · severity {e(inc['severity'])}"),
           P(f"Responsible team: <b>{e(inc['team'])}</b>"), P(f"Started {e(str(inc['started_at']))} · recovered {e(str(inc['recovered_at'] or 'still ongoing'))} · duration {inc['duration_min']} min · measured from {e(', '.join(inc['measured_from']) or 'n/a')}"),
           Spacer(1, 6), P("What was measured", "Heading2")]
    out += [P(f"• {e(x)}") for x in ev["findings"]] or [P("No single metric stood out against its normal level; see tables.")]
    if ev["normal"]: out += [P("Normal at the same time (ruling other areas out)", "Heading2")] + [P(f"• {e(x)}") for x in ev["normal"]]
    if ev["also"]: out += [P("Other components also affected", "Heading2")] + [P(f"• {e(x)}") for x in ev["also"]]
    def tab(t):
        rows = [["Measurement", "Normal (before)", "During (median)", "Worst", ""]] + [[P(e(m["label"])), "–" if m["before"] is None else m["before"], m["during"], m["worst"], "ELEVATED" if m["elevated"] else ""] for m in t["metrics"]]
        tb = Table(rows, colWidths=[190, 80, 80, 60, 70], repeatRows=1)
        tb.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b1426")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.3, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 8)]))
        return [P(f"<b>{e(t['label'])}</b> – {t['samples']} checks, {t['ok_pct']}% OK, {t['failed']} failed, {t['timeouts']} timed out"), tb, Spacer(1, 6)]
    out += [Spacer(1, 6), P("Measurements in the affected area", "Heading2")]
    for t in ev["affected"]: out += tab(t)
    out += [P("Other components (same period)", "Heading2")]
    for t in ev["other"]: out += tab(t)
    if ev["limit"]: out += [P(f"<i>{e(ev['limit'])}</i>")]
    out += [Spacer(1, 6), P("Message ready to send", "Heading2"), P(e(ev["message"]).replace("\n", "<br/>")),
            P("<i>Labels: results are measurements; the cause is an inference (Likely/Possible cause). PulseCheck cannot see inside the NAS, Blaze or the provider's network.</i>")]
    doc.build(out); return buf.getvalue()
