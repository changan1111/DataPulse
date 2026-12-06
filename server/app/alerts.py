"""Alert delivery: e-mail (SMTP) and webhook (Slack/Teams-compatible JSON). Failures are returned, never swallowed."""
import json, smtplib, ssl, urllib.request
from email.message import EmailMessage
from .incidents import RANK

def message(inc, kind):
    head = {"opened": "INCIDENT OPENED", "recovered": "RECOVERED", "escalated": "ESCALATED TO CRITICAL", "test": "TEST ALERT"}[kind]
    lines = [f"[PulseCheck] {head}: {inc['label']} – {inc['component']} ({inc['severity']})",
             f"Responsible team: {inc['team']}", f"Affected: {inc['affected_count']} of {inc['total_reporting']} reporting machine(s)",
             f"Started: {inc['started_at']}" + (f" · Recovered: {inc['recovered_at']}" if inc.get("recovered_at") else ""),
             f"Detection: {inc['detection_method']} · Confidence: {inc['confidence']}"]
    lines += [f"- {e['text']}" for e in inc.get("evidence", [])[:6]]
    if kind != "recovered": lines.append(f"Next action: {inc['recommended_action']}")
    return lines[0], "\n".join(lines)

def send_email(a, to, subject, body):
    m = EmailMessage(); m["Subject"], m["From"], m["To"] = subject, a["sender"], ", ".join(to); m.set_content(body)
    with smtplib.SMTP(a["smtp_host"], a["smtp_port"], timeout=10) as s:
        if a.get("starttls"): s.starttls(context=ssl.create_default_context())
        if a.get("smtp_user"): s.login(a["smtp_user"], a["smtp_password"])
        s.send_message(m)

def send_webhook(url, text):
    req = urllib.request.Request(url, json.dumps({"text": text}).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        if r.status >= 300: raise RuntimeError(f"webhook returned HTTP {r.status}")

def dispatch(a, inc, kind, team_email=None):
    """Returns [{channel, ok, error}]. Respects ALERT_MIN_SEVERITY (judged on the incident's peak severity) and ALERT_ON_RECOVERY."""
    if kind != "test":
        if RANK[inc.get("peak_severity", inc["severity"])] < RANK[a["min_severity"]]: return []
        if kind == "recovered" and not a["on_recovery"]: return []
    subject, body = message(inc, kind); out = []
    to = sorted({x for x in (list(a["email_to"]) + ([team_email] if team_email else [])) if x})
    if to and a.get("smtp_host"):
        try: send_email(a, to, subject, body); out.append(dict(channel="email: " + ", ".join(to), ok=True, error=None))
        except Exception as e: out.append(dict(channel="email", ok=False, error=str(e)[:200]))
    if a.get("webhook"):
        try: send_webhook(a["webhook"], body); out.append(dict(channel="webhook", ok=True, error=None))
        except Exception as e: out.append(dict(channel="webhook", ok=False, error=str(e)[:200]))
    return out
