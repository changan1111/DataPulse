"""Responsibility mapping and incident lifecycle (pure logic, no DB). Inputs are measurement-based findings only;
no complaint counts are used anywhere."""
AREAS = ("nas", "network", "internet", "blaze", "app", "workstation", "unknown")
DEFAULT_TEAMS = {"nas": "Storage / NAS administrators", "network": "Network team", "internet": "Internet provider / network team",
                 "blaze": "Blaze NRCS administrators", "app": "Application owner", "workstation": "Desktop support", "unknown": "IT operations"}
RANK = {"info": 0, "warning": 1, "critical": 2}

def area_of(f):
    c, keys = f["component"], f.get("keys", [])
    if c.startswith(("Workstation", "This machine")): return "workstation"
    if c.startswith("Unclear"): return "unknown"
    if c.startswith(("Local network", "Network path")): return "network"  # a slow path is the network team's, even when it ends at the NAS/Blaze
    if c.startswith("Internet"): return "internet"
    if c.startswith("NAS") or any(k.startswith("nas:") for k in keys): return "nas"
    if c.startswith("Blaze") or "blaze" in keys: return "blaze"
    if any(k.startswith("app:") for k in keys): return "app"
    if "gateway" in keys: return "network"
    return "unknown"

def fingerprint(f):
    a = area_of(f); keys = sorted(k for k in f.get("keys", []) if k != "workstation")
    if a == "workstation": ident = (f.get("affected_devices") or ["?"])[0]
    elif a == "network" and "gateway" in keys: ident = "gateway"
    elif a == "network" and f["component"].startswith("Network path / equipment"): ident = f["component"]
    else: ident = ",".join(keys) or f["component"]
    return f"{a}:{ident}"

def evaluate(open_inc, findings, pending, cfg):
    """Incident lifecycle. open_inc: [{id, fingerprint, clear_count}]. A problem must persist for open_after evaluations
    to open an incident; an open incident must be absent for recover_after evaluations to be marked recovered."""
    actions, new_pending, seen = [], {}, set()
    by_fp = {i["fingerprint"]: i for i in open_inc}
    for f in findings:
        if f["label"] not in ("Likely cause", "Possible cause") or f["severity"] not in ("warning", "critical"): continue
        fp = f["fingerprint"]; seen.add(fp)
        if fp in by_fp: actions.append(("update", by_fp[fp]["id"], f))
        else:
            n = pending.get(fp, 0) + 1
            if n >= cfg["open_after"]: actions.append(("open", None, f))
            else: new_pending[fp] = n
    for i in open_inc:
        if i["fingerprint"] not in seen:
            n = i.get("clear_count", 0) + 1
            actions.append(("resolve", i["id"], None) if n >= cfg["recover_after"] else ("clear_tick", i["id"], n))
    return actions, new_pending

def detection_method(f, devices):
    comps = [d["components"][k] for d in devices if d["name"] in f.get("affected_devices", []) for k in f.get("keys", []) if k in d["components"]]
    if any(c.get("deviations") for c in comps): return "Learned-baseline deviation (moving average vs normal)"
    if any(c.get("state") == "failed" for c in comps): return "Consecutive failed checks"
    return "Threshold breach on consecutive checks"
