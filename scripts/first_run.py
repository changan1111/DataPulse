#!/usr/bin/env python3
"""PulseCheck first-run helper (standard library only, same on Mac and Windows).

Makes sure .env exists and that PULSECHECK_ENROLL_KEY and PULSECHECK_ADMIN_PASSWORD are not the placeholders:
random values are created, written into .env, and shown ONCE on screen. Values you already set are never touched.
The admin password is only created while the database has no users yet (it is only used when the first admin is made;
after that, change it from Settings in the dashboard). Run by start_server.sh / start_server.bat; safe to run again."""
import os, re, secrets, shutil, sqlite3, sys
from pathlib import Path

DEFAULT_KEY, DEFAULT_PW = "change-me-enroll-key", "change-me-now"

def get(text, name):
    m = re.search(rf"^{name}=([^\r\n]*)", text, re.M)
    return m.group(1).strip().strip("\"'") if m else None

def put(text, name, value):
    if re.search(rf"^{name}=", text, re.M): return re.sub(rf"^{name}=[^\r\n]*", lambda m: f"{name}={value}", text, count=1, flags=re.M)
    nl = "\r\n" if "\r\n" in text else "\n"
    return text + ("" if text.endswith("\n") or not text else nl) + f"{name}={value}{nl}"

def new_key(): return secrets.token_urlsafe(24)                                  # 32 characters
def new_password(): return secrets.token_urlsafe(12) + "!" + str(secrets.randbelow(90) + 10)   # 10+ chars, letters + digits + a symbol

def users_exist(root, text):
    """True if the database already has users (or we cannot tell): then the admin password in .env is not used and must not be 'created'."""
    url = get(text, "PULSECHECK_DB_URL") or "sqlite:///./data/pulsecheck.db"
    if not url.startswith("sqlite:///"): return True
    p = Path(url[len("sqlite:///"):]); p = p if p.is_absolute() else root / p
    if not p.exists(): return False
    try:
        with sqlite3.connect(f"file:{p.as_posix()}?mode=ro", uri=True) as c: return c.execute("select count(*) from users").fetchone()[0] > 0
    except sqlite3.Error: return False                                              # file exists but no users table yet (an earlier start was refused)

def main(root=None, out=print):
    root = Path(root or Path(__file__).resolve().parents[1]); env, example = root / ".env", root / ".env.example"
    if not env.exists():
        if not example.exists(): out("ERROR: .env.example not found in " + str(root)); return None
        shutil.copyfile(example, env); out("Created .env from .env.example")
    raw = env.read_bytes().decode("utf-8"); text = raw; made = {}
    key = get(text, "PULSECHECK_ENROLL_KEY")
    if key in (None, "", DEFAULT_KEY) or len(key) < 16: made["key"] = new_key(); text = put(text, "PULSECHECK_ENROLL_KEY", made["key"])
    pw = get(text, "PULSECHECK_ADMIN_PASSWORD")
    if (pw in (None, "", DEFAULT_PW) or len(pw) < 10) and not users_exist(root, text): made["password"] = new_password(); text = put(text, "PULSECHECK_ADMIN_PASSWORD", made["password"])
    if text != raw:
        env.write_bytes(text.encode("utf-8"))
        try: os.chmod(env, 0o600)
        except OSError: pass
        user = get(text, "PULSECHECK_ADMIN_USER") or "admin"; bar = "=" * 66
        out(bar); out(" PulseCheck first run: secrets created and saved in .env"); 
        if "password" in made: out(f"   Dashboard sign-in:   {user}  /  {made['password']}")
        if "key" in made: out(f"   Enroll key (to add other computers):  {made['key']}")
        out(" Write them down now. Change the password later in Settings."); out(bar)
    return made

if __name__ == "__main__":
    sys.exit(0 if main() is not None else 1)
