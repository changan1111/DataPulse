"""Fast Blaze API probe (module "blazeapi").

Times the same kind of read-only requests the Blaze web page (and tools such as Storigen) make, so a slow Blaze
DATABASE shows up even when Blaze's home page still loads quickly. Only GET requests, plus the login POST the Blaze
page itself sends. Credentials come from this machine's environment, never from the server:

    BLAZE_API_USERNAME + BLAZE_API_PASSWORD_HASH   the probe logs in by itself (use a DEDICATED Blaze user)
    or BLAZE_API_SESSION_ID (+ BLAZE_API_USERNAME)  a ready session cookie (it will not renew itself)

Safety: logins are at least LOGIN_GAP seconds apart; after MAX_LOGIN_FAILS failures in a row logins pause for
PAUSE seconds so a wrong hash cannot lock the Blaze account. Passwords and hashes are never logged or uploaded.
"""
import os, re, threading, time
import requests
from .common import *

LOGIN_GAP, MAX_LOGIN_FAILS, PAUSE = 60, 3, 900
_S = dict(sid=None, user=None, login_at=0.0, fails=0, pause_until=0.0, last_err=None, no_renew_until=0.0)
_L = threading.Lock()
_AUTH_CODES = (400, 401, 403, 404)          # what Blaze answers for an invalid/expired session (seen in captures)

def reset():
    with _L: _S.update(sid=None, user=None, login_at=0.0, fails=0, pause_until=0.0, last_err=None, no_renew_until=0.0)

def _login(base, user, pw_hash, timeout):
    """POST /DataService/sessions like the Blaze page: form username, password (the page's hash), _ (ms). -> session id."""
    hdr = {"Accept": "application/json, text/javascript, */*; q=0.01", "X-Requested-With": "XMLHttpRequest",
           "Referer": base + "/blaze/", "User-Agent": "PulseCheck/0.5", "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"}
    try:
        r = requests.post(base + "/DataService/sessions", data=[("username", user), ("password", pw_hash), ("_", int(time.time() * 1000))],
                          headers=hdr, timeout=timeout, allow_redirects=False)
    except requests.RequestException as e: raise RuntimeError(f"could not reach Blaze for the login ({type(e).__name__})")
    if r.status_code >= 400: raise RuntimeError(f"Blaze refused the login (HTTP {r.status_code}): check BLAZE_API_USERNAME / BLAZE_API_PASSWORD_HASH")
    m = re.search(r"sessionId=([^;,\s]+)", r.headers.get("Set-Cookie", "") or "") or re.search(r"/sessions/([^/?#\s]+)\s*$", r.headers.get("Location", "") or "")
    if not m: raise RuntimeError("Blaze accepted the login but sent no session id")
    return m.group(1)

def _session(base, timeout, force_new=False):
    """-> (sid, user, error). Logs in when needed and allowed."""
    user = os.environ.get("BLAZE_API_USERNAME", "").strip(); pw = os.environ.get("BLAZE_API_PASSWORD_HASH", "").strip()
    fixed = os.environ.get("BLAZE_API_SESSION_ID", "").strip()
    with _L:
        if force_new: _S["sid"] = None
        if _S["sid"] is None and fixed and not force_new and _S["login_at"] == 0.0: _S["sid"] = fixed; _S["user"] = user      # first use of the given cookie
        if _S["sid"]: return _S["sid"], _S["user"] or user, None
        if not (user and pw):
            return None, user, ("the Blaze session is not valid any more: set a new BLAZE_API_SESSION_ID, or BLAZE_API_USERNAME + BLAZE_API_PASSWORD_HASH so the probe logs in by itself"
                                if fixed else "BLAZE_API_USERNAME and BLAZE_API_PASSWORD_HASH (or BLAZE_API_SESSION_ID) are not set on this machine")
        t = time.time()
        if t < _S["pause_until"]: return None, user, f"automatic login paused for {int(_S['pause_until'] - t)} s after {MAX_LOGIN_FAILS} failures: {_S['last_err']}"
        if t - _S["login_at"] < LOGIN_GAP and _S["login_at"] and _S["last_err"]: return None, user, f"waiting before the next login try: {_S['last_err'] or 'previous login failed'}"
        _S["login_at"] = t
        try: sid = _login(base, user, pw, timeout)
        except RuntimeError as e:
            _S["fails"] += 1; _S["last_err"] = str(e)
            if _S["fails"] >= MAX_LOGIN_FAILS: _S["pause_until"] = t + PAUSE; _S["fails"] = 0
            return None, user, str(e)
        _S["sid"], _S["user"], _S["fails"], _S["last_err"] = sid, user, 0, None
        return sid, user, None

def _stamp(path):
    return path + ("&" if "?" in path else "?") + "_=" + str(int(time.time() * 1000))     # the Blaze page adds the same cache-buster

def _one(base, label, path, sid, user, timeout, thr):
    hdr = {"Cookie": f"sessionId={sid}; username={user}", "Accept": "application/json", "X-Requested-With": "XMLHttpRequest", "Referer": base + "/blaze/"}
    r = http_probe(base + _stamp(path.replace("{sid}", sid)), timeout=timeout, headers=hdr)
    m = {k: r[k] for k in ("status_code", "dns_ms", "connect_ms", "ttfb_ms", "total_ms", "timeout")}
    return r, m

def run(cfg, ctx):
    c = cfg.get("blazeapi"); b = cfg.get("blaze")
    if not c or not b or not c.get("paths"): return []
    if ctx.get("role") == "workstation" and os.environ.get("BLAZE_API_ON_WORKSTATION") != "1": return []      # one measuring machine is enough
    base, timeout, thr = b["base_url"].rstrip("/"), float(c.get("timeout") or 15), cfg["thresholds"]
    limit = thr.get("blaze_api_ms", 1500); out = []
    sid, user, err = _session(base, timeout)
    if not sid: return [result("blazeapi", "setup", "skipped", error=err)]
    for p in c["paths"]:
        label, path = p["label"], p["path"]
        r, m = _one(base, label, path, sid, user, timeout, thr)
        if r["ok"] and r["status_code"] in _AUTH_CODES:                                  # session rejected: renew once, repeat once
            code = r["status_code"]
            if time.time() < _S["no_renew_until"]: out.append(result("blazeapi", label, "failed", m, error=f"HTTP {code}: Blaze rejects this request even with a fresh session; check the path in BLAZE_API_PATHS")); continue
            sid2, user2, err2 = _session(base, timeout, force_new=True)
            if not sid2: out.append(result("blazeapi", label, "skipped", m, error=f"Blaze rejected the session (HTTP {code}); {err2}")); continue
            sid, user = sid2, user2; r, m = _one(base, label, path, sid, user, timeout, thr)
            if r["ok"] and r["status_code"] in _AUTH_CODES:                              # a fresh session is rejected too: the PATH is wrong, not the session: stop renewing for 10 min
                with _L: _S["no_renew_until"] = time.time() + 600
                out.append(result("blazeapi", label, "failed", m, error=f"HTTP {r['status_code']} even with a fresh session: check the path in BLAZE_API_PATHS")); continue
        if not r["ok"]: out.append(result("blazeapi", label, "failed", m, error=r["error"])); continue
        if r["status_code"] != 200: out.append(result("blazeapi", label, "failed", m, error=f"HTTP {r['status_code']}, expected 200")); continue
        if r["total_ms"] > limit:
            net = sum(r[k] or 0 for k in ("dns_ms", "connect_ms")); app = r["ttfb_ms"] or 0
            out.append(result("blazeapi", label, "degraded", m, notes=[f"total_ms={r['total_ms']} vs limit {limit}", "network" if net > app else "application (Blaze answered slowly)"]))
        else: out.append(result("blazeapi", label, "ok", m))
    return out
