import hashlib, hmac, secrets, time
from collections import defaultdict, deque

_ITER = 200_000

def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, _ITER)
    return f"pbkdf2${_ITER}${salt.hex()}${dk.hex()}"

def verify_password(pw: str, stored: str) -> bool:
    try:
        _, it, salt, dk = stored.split("$")
        new = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(new.hex(), dk)
    except Exception:
        return False

def new_token() -> str: return secrets.token_urlsafe(32)
def token_hash(t: str) -> str: return hashlib.sha256(t.encode()).hexdigest()
def safe_eq(a: str, b: str) -> bool: return hmac.compare_digest(a.encode(), b.encode())

class RateLimiter:
    """Sliding-window limiter, per key, in memory (single-process server)."""
    def __init__(self, per_min: int): self.per_min, self.hits = per_min, defaultdict(deque)
    def allow(self, key: str) -> bool:
        now, q = time.monotonic(), self.hits[key]
        while q and now - q[0] > 60: q.popleft()
        if len(q) >= self.per_min: return False
        q.append(now); return True

COMMON = {"password", "password1", "password123", "changeme", "change-me-now", "admin", "admin123", "letmein", "qwerty123", "welcome1"}

def check_password(pw, username=""):
    """Returns an error message or None."""
    if len(pw) < 10: return "Password must be at least 10 characters."
    if pw.lower() in COMMON or (username and pw.lower() == username.lower()): return "Password is too easy to guess."
    classes = sum(bool(x) for x in (any(c.isalpha() for c in pw), any(c.isdigit() for c in pw), any(not c.isalnum() for c in pw)))
    return None if classes >= 2 else "Use letters plus digits or symbols."

class LoginGuard:
    """Locks a (client, username) pair after repeated failures. In-memory; resets on restart."""
    def __init__(self, max_fail=5, lock_s=300, clock=time.monotonic):
        self.max_fail, self.lock_s, self.clock, self.fails, self.until = max_fail, lock_s, clock, defaultdict(int), {}
    def locked(self, key):
        left = self.until.get(key, 0) - self.clock()
        if left <= 0: self.until.pop(key, None); return 0
        return int(left) + 1
    def fail(self, key):
        self.fails[key] += 1
        if self.fails[key] >= self.max_fail: self.until[key] = self.clock() + self.lock_s; self.fails[key] = 0
    def ok(self, key): self.fails.pop(key, None); self.until.pop(key, None)
