"""Generates docs/CONFIGURATION.md from .env.example (every option, its default and its description)."""
import re
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

def parse(text):
    rows, desc, section = [], [], ""
    for line in text.splitlines():
        if line.startswith("# ---"): section = line.strip("# -").strip(); desc = []; rows.append(("#", section, "")); continue
        m = re.match(r"^#?\s*([A-Z][A-Z0-9_]+)=(.*)$", line)
        if m: rows.append((m.group(1), m.group(2), " ".join(desc))); desc = []
        elif line.startswith("#"): desc.append(line.lstrip("# ").strip())
        else: desc = []
    return rows

if __name__ == "__main__":
    out = ["# Configuration reference", "", "Generated from `.env.example`. Edit `.env` (never commit it) and restart the server. Options starting with `#` in `.env` are optional.", ""]
    for k, v, d in parse((ROOT / ".env.example").read_text()):
        if k == "#": out += ["", f"## {v}", "", "| Option | Default | Meaning |", "|---|---|---|"]
        else: out.append(f"| `{k}` | `{v or '(empty)'}` | {d.replace('|', '/')} |")
    (ROOT / "docs" / "CONFIGURATION.md").write_text("\n".join(out) + "\n"); print("docs/CONFIGURATION.md written")
