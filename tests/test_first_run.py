"""first_run.py: secrets are created once, never overwrite real values, and the server accepts them."""
import os, re, shutil, sqlite3, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "server")]
import first_run as F

class FirstRun(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree, self.d, True); shutil.copyfile(ROOT / ".env.example", self.d / ".env.example"); self.lines = []
    def run_(self): return F.main(self.d, out=self.lines.append)
    def env(self): return (self.d / ".env").read_text()
    def test_creates_env_and_both_secrets_and_server_accepts_them(self):
        made = self.run_(); self.assertEqual(set(made), {"key", "password"}); t = self.env()
        self.assertEqual(F.get(t, "PULSECHECK_ENROLL_KEY"), made["key"]); self.assertEqual(F.get(t, "PULSECHECK_ADMIN_PASSWORD"), made["password"])
        self.assertTrue(any(made["password"] in l for l in self.lines) and any(made["key"] in l for l in self.lines))
        from app.config import Settings
        with mock.patch.dict(os.environ, dict(PULSECHECK_ENROLL_KEY=made["key"], PULSECHECK_ADMIN_PASSWORD=made["password"], PULSECHECK_ADMIN_USER="admin")):
            self.assertEqual(Settings().load().fatal_errors(need_admin_password=True), [])
    def test_generated_values_always_pass_the_password_rules(self):
        from app.security import check_password
        for _ in range(300): self.assertIsNone(check_password(F.new_password(), "admin")); self.assertGreaterEqual(len(F.new_key()), 16)
    def test_other_lines_untouched_and_idempotent(self):
        before = (self.d / ".env.example").read_text(); self.run_(); after = self.env(); self.lines.clear()
        strip = lambda s: [l for l in s.splitlines() if not l.startswith(("PULSECHECK_ENROLL_KEY=", "PULSECHECK_ADMIN_PASSWORD="))]
        self.assertEqual(strip(before), strip(after)); self.assertEqual(self.run_(), {}); self.assertEqual(self.env(), after); self.assertEqual(self.lines, [])      # second run: silent, no change
    def test_real_values_are_never_replaced(self):
        (self.d / ".env").write_text("PULSECHECK_ENROLL_KEY=my-own-enroll-key-123\nPULSECHECK_ADMIN_PASSWORD=Mine#Strong2026\nX=1\n"); self.assertEqual(self.run_(), {})
        self.assertIn("my-own-enroll-key-123", self.env()); self.assertIn("Mine#Strong2026", self.env())
    def test_weak_user_values_are_replaced(self):
        (self.d / ".env").write_text("PULSECHECK_ENROLL_KEY=short\nPULSECHECK_ADMIN_PASSWORD=abc\n"); self.assertEqual(set(self.run_()), {"key", "password"})
    def test_missing_lines_are_added_and_crlf_is_kept(self):
        (self.d / ".env").write_bytes(b"A=1\r\nPULSECHECK_ENROLL_KEY=change-me-enroll-key\r\n"); made = self.run_(); raw = (self.d / ".env").read_bytes()
        self.assertIn(("PULSECHECK_ENROLL_KEY=" + made["key"]).encode() + b"\r\n", raw); self.assertIn(b"PULSECHECK_ADMIN_PASSWORD=" + made["password"].encode(), raw)
    def db(self, users):
        (self.d / "data").mkdir(exist_ok=True); c = sqlite3.connect(self.d / "data" / "pulsecheck.db"); c.execute("create table users (id integer primary key, username text)")
        [c.execute("insert into users (username) values ('admin')") for _ in range(users)]; c.commit(); c.close()
    def test_password_not_created_when_admin_already_exists(self):
        self.db(1); made = self.run_(); self.assertEqual(set(made), {"key"}); self.assertEqual(F.get(self.env(), "PULSECHECK_ADMIN_PASSWORD"), F.DEFAULT_PW)
    def test_password_created_when_db_exists_but_has_no_users(self):          # an earlier start was refused after the tables were made
        self.db(0); self.assertIn("password", self.run_())
    def test_non_sqlite_database_is_left_alone(self):
        (self.d / ".env").write_text("PULSECHECK_DB_URL=postgresql://x/y\n"); self.assertEqual(set(self.run_()), {"key"})

if __name__ == "__main__": unittest.main()
