"""Consistent online backup of the SQLite database (safe while the server runs).
Usage: python scripts/backup.py [--keep 14]. Schedule it daily (Task Scheduler / launchd / cron)."""
import os, sqlite3, sys, time
from pathlib import Path

def backup(db_path, out_dir, keep=14):
    src = Path(db_path)
    if not src.is_file(): raise SystemExit(f"Database not found: {src}")
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    dest = out / f"pulsecheck-{time.strftime('%Y%m%d-%H%M%S')}.db"
    a = sqlite3.connect(src); b = sqlite3.connect(dest)
    try: a.backup(b)
    finally: a.close(); b.close()
    for old in sorted(out.glob("pulsecheck-*.db"))[:-keep]: old.unlink()
    return dest

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(root / "server"))
    from app.config import settings
    if not settings.db_url.startswith("sqlite:///"): raise SystemExit("This helper backs up SQLite only. For PostgreSQL use pg_dump.")
    keep = int(sys.argv[sys.argv.index("--keep") + 1]) if "--keep" in sys.argv else 14
    print("Backup written:", backup(root / settings.db_url[len("sqlite:///"):], root / "data" / "backups", keep))
