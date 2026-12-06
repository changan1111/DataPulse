"""Correlation engine (pure logic). Compares component health across workstations and names the most
likely problem area with evidence and an honest confidence level. Never claims certainty."""
import ipaddress, re
from collections import defaultdict
from statistics import median

BAD, REPORTING = ("degraded", "failed"), ("ok", "degraded", "failed", "suspect")
NET_KEYS = {"tcp_connect_ms", "host_reachable"}
STORE_KEYS = {"list_ms", "stat_ms", "open_ms", "read_mbps", "write_mbps"}
DEFAULTS = dict(min_devices=3, min_fraction=0.5, min_comparators=2, conc=0.8, prefix=24, segments=None)
CONF = "Confirmed measurement"

def parse_segments(text):
    """'Studio A=10.1.1.0/24,Newsroom=10.1.2.0/24' -> [(name, network)]"""
    out = []
    for part in (text or "").split(","):
        if "=" in part:
            n, c = part.split("=", 1)
            try: out.append((n.strip(), ipaddress.ip_network(c.strip(), strict=False)))
            except ValueError: pass
    return out

def segment_of(ip, prefix=24, segments=None):
    try: a = ipaddress.ip_address(ip)
    except ValueError: return "unknown"
    for name, net in segments or []:
        if a in net: return name
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False)) if a.version == 4 else "unknown"

def _label(k):
    if k == "gateway": return "LAN gateway"
    if k == "internet": return "Internet"
    if k == "blaze": return "Blaze NRCS"
    kind, _, name = k.partition(":")
    return {"nas": f"NAS '{name}'", "app": name, "lan": f"LAN server {name}"}.get(kind, k)

def _stat(devs, k):
    return ([d for d in devs if d["components"].get(k, {}).get("state") in REPORTING],
            [d for d in devs if d["components"].get(k, {}).get("state") in BAD])

def _since(devs, keys):
    s = [d["components"][k]["since"] for d in devs for k in keys if d["components"].get(k, {}).get("since")]
    return min(s) if s else None

def _med(devs, k):
    vals = defaultdict(list)
    for d in devs:
        c = d["components"].get(k, {})
        for bk in c.get("bad_keys", []):
            v = c.get("metrics", {}).get(bk)
            if isinstance(v, (int, float)) and not isinstance(v, bool): vals[bk].append(v)
    return ", ".join(f"{bk}={round(median(v), 1)}" for bk, v in sorted(vals.items()))

def _confidence(frac, rep, comparators):
    score = (2 if frac >= 0.8 else 1 if frac >= 0.5 else 0) + (1 if rep >= 5 else 0) + min(comparators, 2)
    return "high" if score >= 4 else "medium" if score >= 2 else "low"

def _finding(component, label, conf, affected, total, devs, keys, evidence, action, severity="warning"):
    failed = any(d["components"].get(k, {}).get("state") == "failed" for d in affected for k in keys)
    return dict(id=re.sub(r"\W+", "-", component.lower()).strip("-"), component=component, label=label, confidence=conf,
                severity="critical" if failed and severity != "info" else severity, affected_count=len(affected),
                total_reporting=total, affected_devices=sorted(d["name"] for d in affected), first_detected=_since(affected, keys),
                status="active", evidence=[dict(label=l, text=t) for l, t in evidence], recommended_action=action, keys=list(keys))

def correlate(devices, cfg=None):
    c = {**DEFAULTS, **(cfg or {})}
    devices = [dict(d) for d in devices]
    if len(devices) == 1: return single_vantage(devices[0])  # one-machine install: compare components with each other
    for d in devices: d.setdefault("segment", segment_of(d.get("ip", ""), c["prefix"], c["segments"]))
    keys = sorted({k for d in devices for k in d["components"] if k != "workstation"})
    st = {k: _stat(devices, k) for k in keys}
    wide = lambda k: len(st[k][0]) >= c["min_devices"] and len(st[k][1]) / len(st[k][0]) >= c["min_fraction"]
    healthy = lambda k, ex=(): len(st[k][0]) - len(st[k][1]) >= 2 and len(st[k][1]) / len(st[k][0]) <= 0.2
    findings, consumed = [], set()

    def normals(exclude):
        ev, n = [], 0
        for k in keys:
            if k in exclude or not healthy(k): continue
            rep, aff = st[k]; ev.append((CONF, f"{_label(k)} normal on {len(rep) - len(aff)} of {len(rep)} workstations."))
            n += len(rep) >= c["min_devices"]
        return ev, n

    def fact(k):
        rep, aff = st[k]; m = _med(aff, k)
        return (CONF, f"{len(aff)} of {len(rep)} workstations report {_label(k)} degraded or failing" + (f" (median {m})." if m else "."))

    gw_bad, inet_bad = "gateway" in st and wide("gateway"), "internet" in st and wide("internet")
    shared = [k for k in keys if k not in ("gateway", "internet")]
    shared_wide = [k for k in shared if wide(k)]

    if gw_bad:
        rep, aff = st["gateway"]; down = shared_wide + (["internet"] if inet_bad else [])
        ev = [fact("gateway")] + [fact(k) for k in down]
        ev.append(("Insight", "Services behind the gateway are slow at the same time, consistent with a shared local-network cause."))
        findings.append(_finding("Local network (gateway / core switching)", "Likely cause", _confidence(len(aff) / len(rep), len(rep), 0), aff, len(rep), devices, ["gateway"] + down, ev,
            "Check core/distribution switch load, gateway CPU and uplinks; run a traceroute from an affected workstation."))
        consumed |= {"gateway", "internet", *shared_wide}
    elif inet_bad:
        rep, aff = st["internet"]; ev, nn = normals({"internet"}); ev.insert(0, fact("internet"))
        gwn = "gateway" in st and healthy("gateway")
        findings.append(_finding("Internet connectivity / upstream provider", "Likely cause" if gwn else "Possible cause", _confidence(len(aff) / len(rep), len(rep), nn), aff, len(rep), devices, ["internet"], ev,
            "Check the ISP link and firewall; test from a device outside the firewall; contact the ISP if the LAN gateway is normal."))
        consumed.add("internet")

    # concentration of a problem in one network segment (Example 4)
    seg_groups = defaultdict(list)
    for k in shared:
        rep, aff = st[k]
        if k in consumed or len(aff) < 2: continue
        by_seg = defaultdict(list)
        for d in aff: by_seg[d["segment"]].append(d)
        top = max(by_seg, key=lambda s: len(by_seg[s]))
        in_seg = [d for d in rep if d["segment"] == top]; other = [d for d in rep if d["segment"] != top]
        other_bad = [d for d in other if d in aff]
        if (len(by_seg[top]) / len(aff) >= c["conc"] and len(in_seg) >= 2 and len(by_seg[top]) / len(in_seg) >= 0.5
                and len(other) >= 1 and len(other_bad) / len(other) <= 0.2):
            seg_groups[top].append(k); consumed.add(k)
    for seg, ks in seg_groups.items():
        aff = [d for k in ks for d in st[k][1] if d["segment"] == seg]; aff = list({d["id"]: d for d in aff}.values())
        ev = [(CONF, f"{len([d for d in st[k][1] if d['segment'] == seg])} of {len([d for d in st[k][0] if d['segment'] == seg])} workstations in segment {seg} report {_label(k)} degraded; "
                     f"{len([d for d in st[k][0] if d['segment'] != seg]) - len([d for d in st[k][1] if d['segment'] != seg])} of {len([d for d in st[k][0] if d['segment'] != seg])} elsewhere are normal.") for k in ks]
        nn = normals(set(ks))[1]
        total = len({d["id"] for k in ks for d in st[k][0] if d["segment"] == seg})
        findings.append(_finding(f"Network path / equipment serving segment {seg}", "Likely cause", _confidence(1.0, total, nn), aff, total, devices, ks, ev,
            f"Inspect the switch and uplink serving {seg} (port errors, link speed, utilisation); run the full diagnostic on one workstation in {seg} and one elsewhere."))

    for k in shared:
        if k in consumed or not wide(k): continue
        rep, aff = st[k]; ev, nn = normals({k}); ev.insert(0, fact(k)); conf = _confidence(len(aff) / len(rep), len(rep), nn)
        if k.startswith("nas:"):
            bk = [set(d["components"][k].get("bad_keys", [])) for d in aff]
            net = sum(1 for b in bk if b & NET_KEYS) >= len(aff) / 2; sto = sum(1 for b in bk if b & STORE_KEYS) >= len(aff) / 2
            if sto and not net: comp, act = f"NAS storage / server – {_label(k)}", "Check NAS CPU, disks/RAID health and running jobs (rebuild, scrub, backup); review active SMB/NFS sessions."; ev.append(("Insight", "Network connect time is normal while file operations are slow, which points at the NAS itself."))
            elif net and not sto: comp, act = f"Network path to {_label(k)}", "Check NIC, link aggregation and switch ports toward the NAS for errors, duplex or speed mismatches."; ev.append(("Insight", "Connection to the NAS is slow or failing, which points at the network path."))
            else: comp, act = f"{_label(k)} or its network path", "Check NAS health first, then the switch ports and links toward the NAS."
        elif k == "blaze":
            comp, act = "Blaze application or backend", "Check Blaze application and database server health, service logs and recent changes."
        else: comp, act = f"{_label(k)} service", "Check the service host, its logs and recent changes."
        findings.append(_finding(comp, "Likely cause", conf, aff, len(rep), devices, [k], ev, act)); consumed.add(k)

    # individual workstations (Examples 3)
    indiv = defaultdict(list)
    for k in shared:
        if k not in consumed:
            for d in st[k][1]: indiv[d["id"]].append(k)
    insufficient = defaultdict(list)
    for d in devices:
        ks = indiv.get(d["id"])
        if not ks: continue
        comp = [healthy_cnt for healthy_cnt in (len(st[k][0]) - len(st[k][1]) for k in ks)]
        if min(comp) < c["min_comparators"]: insufficient[d["name"]] += ks; continue
        ev = [(CONF, f"{d['name']} reports {', '.join(_label(k) for k in ks)} degraded; {min(comp)}+ other workstations measure the same target(s) normally.")]
        w = d["components"].get("workstation", {})
        if w.get("state") in BAD:
            ev.append((CONF, "Workstation resources: " + ("; ".join(w.get("notes", [])) or "degraded") + "."))
            findings.append(_finding(f"Workstation {d['name']}", "Likely cause", "high" if min(comp) >= 3 else "medium", [d], 1, devices, ks + ["workstation"], ev,
                f"Check running processes, memory pressure and free disk on {d['name']}; rerun the full diagnostic after closing heavy applications."))
        else:
            ev.append((CONF, "No CPU, memory or disk pressure measured on this workstation."))
            findings.append(_finding(f"Workstation {d['name']} or its network port/cable", "Possible cause", "medium" if min(comp) >= 3 else "low", [d], 1, devices, ks, ev,
                "Try another network port/cable or another workstation for this user; rerun the full diagnostic."))
    for name, ks in insufficient.items():
        d = next(x for x in devices if x["name"] == name)
        ev = [(CONF, f"{name} reports {', '.join(sorted({_label(k) for k in ks}))} degraded, but fewer than {c['min_comparators']} other workstations measure the same target.")]
        findings.append(_finding(f"Unclear: {name}", "Insufficient evidence", "low", [d], 1, devices, ks, ev,
            "Run the full diagnostic on more workstations (ideally in different segments) to compare."))
    for d in devices:  # resource pressure with no measured service impact
        w = d["components"].get("workstation", {})
        if w.get("state") in BAD and not any(d["id"] in {x["id"] for x in st[k][1]} for k in shared if k in st):
            findings.append(_finding(f"Workstation {d['name']} resource pressure", "Possible cause", "low", [d], 1, devices, ["workstation"],
                [(CONF, "; ".join(w.get("notes", [])) or "Resource usage outside thresholds.")], "Check running processes on this workstation.", "info"))
    order = {"critical": 0, "warning": 1, "info": 2}
    return sorted(findings, key=lambda f: (order[f["severity"]], -f["affected_count"]))

def summarize(findings, devices):
    rep = sum(1 for d in devices if d["components"])
    if not rep: return dict(headline="Insufficient evidence: no workstation has reported measurements yet.", reporting=0)
    if not findings: return dict(headline=f"No active problems detected across {rep} reporting workstations.", reporting=rep)
    f = findings[0]
    return dict(headline=f"{f['label']}: {f['component']} ({f['affected_count']} of {f['total_reporting']} workstations, {f['confidence']} confidence)", reporting=rep)

LIMIT = "Measured from one location only, so this cannot show whether other workstations are affected."

def single_vantage(d):
    """Diagnosis for a one-machine install: the machine's own gateway / internet / NAS / Blaze results are compared
    with each other. Honest by design: confidence never above 'medium' and the single-location limit is always stated."""
    comps = d["components"]; out = []
    bad = [k for k, v in comps.items() if k != "workstation" and v.get("state") in BAD]
    ok = [k for k, v in comps.items() if k != "workstation" and v.get("state") == "ok"]
    ws = comps.get("workstation", {}); ws_bad = ws.get("state") in BAD
    def fact(k):
        m = _med([d], k); return (CONF, f"{_label(k)} is {'failing' if comps[k]['state'] == 'failed' else 'degraded'} from this machine" + (f" ({m})." if m else "."))
    def normals(ex): return [(CONF, f"{_label(k)} is normal from this machine.") for k in ok if k not in ex]
    def F(comp, keys, ev, act, ex, force_low=False):
        n = len([k for k in ok if k not in ex]); low = force_low or n < 2
        out.append(_finding(comp, "Possible cause" if low else "Likely cause", "low" if low else "medium", [d], 1, [d], keys, ev + normals(ex) + [("Limit", LIMIT)], act))
    done = set()
    if "gateway" in bad:
        down = [k for k in bad if k != "gateway"]; done = set(bad)
        F("Local network (as seen from this machine)", ["gateway"] + down, [fact(k) for k in ["gateway"] + down] + [("Insight", "The gateway is slow, so slowness further away may only be a side effect.")],
          "Check the switch and gateway this machine uses; run a traceroute and compare with another cable or port.", set(bad))
    elif "internet" in bad:
        done.add("internet")
        F("Internet connectivity / upstream provider", ["internet"], [fact("internet")], "Check the ISP line and firewall; if the gateway is normal, contact the provider.", {"internet"}, force_low="gateway" not in ok)
    for k in bad:
        if k in done: continue
        bk = set(comps[k].get("bad_keys", [])); ev = [fact(k)]
        if ws_bad:
            F("This machine's own load (results may be unreliable)", [k, "workstation"], ev + [(CONF, "Resources on this machine: " + ("; ".join(ws.get("notes", [])) or "degraded") + ".")],
              "Close heavy applications on this machine and rerun the full diagnostic.", {k}, force_low=True); continue
        if k.startswith("nas:"):
            net, sto = bool(bk & NET_KEYS), bool(bk & STORE_KEYS)
            if sto and not net: comp, act = f"NAS storage / server – {_label(k)}", "Check NAS CPU, disks/RAID health and running jobs (rebuild, scrub, backup); review active SMB/NFS sessions."; ev.append(("Insight", "Connecting to the NAS is normal while file operations are slow, which points at the NAS itself."))
            elif net and not sto: comp, act = f"Network path to {_label(k)}", "Check the cable, switch port and links toward the NAS for errors or speed mismatches."; ev.append(("Insight", "Connecting to the NAS is slow, which points at the network path."))
            else: comp, act = f"{_label(k)} or its network path", "Check NAS health first, then switch ports and links toward the NAS."
        elif k == "blaze":
            net, app = bool(bk & {"dns_ms", "connect_ms", "tls_ms"}), bool(bk & {"ttfb_ms", "total_ms"})
            if net and not (bk & {"ttfb_ms"}): comp, act = "Network path to Blaze", "Check the network between this machine and the Blaze server (switch ports, firewall, load)."; ev.append(("Insight", "Connecting to Blaze is slow, which points at the network or the server's network card."))
            elif app and not net: comp, act = "Blaze application or backend", "Check Blaze application and database server health, service logs and recent changes."; ev.append(("Insight", "Connecting is fast but the first answer is slow, which points at the Blaze application."))
            else: comp, act = "Blaze (network or application)", "Check the Blaze server first, then the network path to it."
        else: comp, act = f"{_label(k)} service", "Check the service host and its logs."
        F(comp, [k], ev, act, {k})
    if ws_bad and not bad:
        out.append(_finding("This machine's resource pressure", "Possible cause", "low", [d], 1, [d], ["workstation"],
                            [(CONF, "; ".join(ws.get("notes", [])) or "Resource usage outside thresholds."), ("Limit", LIMIT)], "Check running processes on this machine.", "info"))
    order = {"critical": 0, "warning": 1, "info": 2}
    return sorted(out, key=lambda f: order[f["severity"]])
