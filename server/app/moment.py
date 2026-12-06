"""Point-in-time view: what each component looked like around a given moment (pure logic)."""
from .evidence import KEYS, comp_label, _med
ORDER = ["failed", "degraded", "unverified", "skipped", "ok"]

def components_at(rows):
    g = {}
    for r in rows:
        if (r["module"] == "workstation" and r["target"] != "self") or (r["module"] == "internet" and r["target"] != "internet"): continue
        g.setdefault((r["module"], r["target"]), []).append(r)
    out = []
    for (m, t), rs in sorted(g.items()):
        sts = [r["status"] for r in rs]; worst = next((s for s in ORDER if s in sts), "ok")
        out.append(dict(module=m, target=t, label=comp_label(m, t), worst=worst, samples=len(rs), ok=sts.count("ok"), degraded=sts.count("degraded"), failed=sts.count("failed"),
                        devices=len({r["device"] for r in rs}), medians={k: _med(rs, k) for k in KEYS.get(m, []) if _med(rs, k) is not None}))
    return out
