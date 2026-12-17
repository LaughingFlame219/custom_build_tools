"""Verification driver.

  python3 -m verify.run samples/*.cfg

For every ASA sample:
  1. convert to PAN-OS and FortiOS
  2. lint the generated text (grammar subset, values, references, definition order)
  3. golden tests: hand-written expected outcomes derived from the sample's documented intent
  4. differential test: thousands of packets through the ASA simulator (on the parsed ASA
     config) and the PAN-OS / FortiOS simulators (on the generated text only) - verdict,
     egress zone and NAT result must agree.
"""
import random
import sys
import os
from collections import Counter
from netconv.asa import parse_asa
from netconv import panos, fortios
from netconv.common import ip2int, int2ip
from .sims import AsaSim, PanSim, FortiSim
from .lint import lint_pan, lint_forti
from .golden import GOLDEN, KNOWN_LIMITS, GOLDEN_ALG


def P(proto, src, dst, dport=None, sport=40000, itype=None, icode=0):
    pr = {"tcp": 6, "udp": 17, "icmp": 1}.get(proto, proto)
    return {"proto": pr, "src": ip2int(src), "dst": ip2int(dst), "dport": dport, "sport": sport,
            "itype": itype, "icode": icode}


def fmt_res(r):
    if r[0] == "error":
        return f"SIMULATION ERROR: {r[1]}"
    if r[0] == "tobox-allow":
        return f"to-the-box traffic ALLOWED by rule '{r[1]}'"
    if r[0] != "allow":
        return r[0]
    _, eg, s, d, dp = r[:5]
    if isinstance(s, int):
        s = int2ip(s)
    elif s[0] == "ifaddr":
        s = f"<{s[1]} address>"
    else:
        s = f"pool({int2ip(s[1])}-{int2ip(s[2])})"
    out = f"allow->{eg} src={s} dst={int2ip(d)}" + (f":{dp}" if dp else "")
    if len(r) > 5 and r[5] is not None:
        out += f" ttl={r[5]}s"
    return out


def fmt_pkt(ing, p):
    pn = {6: "tcp", 17: "udp", 1: "icmp"}.get(p["proto"], str(p["proto"]))
    extra = f" sport={p['sport']} dport={p['dport']}" if p["proto"] in (6, 17) else \
        (f" type={p['itype']}" if p["proto"] == 1 else "")
    return f"[{ing}] {pn} {int2ip(p['src'])} -> {int2ip(p['dst'])}{extra}"


def interesting(m):
    ips, ports = set(), {22, 23, 25, 53, 80, 443, 445, 8080, 3389, 1024, 65535}
    def add_iv(lo, hi):
        for v in (lo, hi, lo + 1, hi - 1, (lo + hi) // 2, lo - 1, hi + 1):
            if 0 < v < 0xFFFFFFFF:
                ips.add(v)
    for o in m.addr_objs.values():
        for lo, hi in o.intervals():
            add_iv(lo, hi)
    for g in m.addr_groups:
        for lo, hi in m.ref_intervals(("grp", g)):
            add_iv(lo, hi)
    for i in m.named_ifaces():
        if i.ip:
            from netconv.common import net_interval
            add_iv(*net_interval(i.ip, i.mask))
    for aces in m.acls.values():
        for a in aces:
            for ref in (a.src, a.dst):
                if ref[0] != "any":
                    for lo, hi in m.ref_intervals(ref):
                        add_iv(lo, hi)
            for at in m.ace_atoms(a):
                for r in (at.dports or []) + (at.sports or []):
                    ports.update({r[0], r[1], max(1, r[0] - 1), min(65535, r[1] + 1)})
    for n in m.nats:
        if n.service and isinstance(n.service[1], int):
            ports.update(n.service[1:])
    for s in m.svc_objs.values():
        for at in s.atoms:
            for r in (at.dports or []) + (at.sports or []):
                ports.update({r[0], r[1]})
    for x in ("8.8.8.8", "1.1.1.1", "203.0.113.200", "100.64.1.1"):
        ips.add(ip2int(x))
    return sorted(ips), sorted(ports)


def random_packets(m, n, seed=7):
    rnd = random.Random(seed)
    ips, ports = interesting(m)
    ifaces = [i.nameif for i in m.named_ifaces()]
    pk = []
    for _ in range(n):
        ing = rnd.choice(ifaces)
        proto = rnd.choice([6, 6, 6, 17, 17, 1, 1, 47, 89, 50])
        p = {"proto": proto, "src": rnd.choice(ips), "dst": rnd.choice(ips),
             "dport": rnd.choice(ports) if rnd.random() < .85 else rnd.randint(1, 65535),
             "sport": rnd.choice([40000, 1023, 1024, 22, 8022, 80, 123]) if rnd.random() < .3 else rnd.randint(1024, 65535),
             "itype": rnd.choice([0, 3, 5, 6, 8, 11, 13, 30, 31]), "icode": 0}
        pk.append((ing, p))
    return pk


def targeted_packets(m):
    """Packets derived from every ACE and NAT rule (edges of each address/port set)."""
    from netconv.plan import dnat_maps, nat_ref_ivs
    pk = []
    bound = {g.acl: g.nameif for g in m.access_groups if g.direction == "in"}
    glob = [g.acl for g in m.access_groups if g.direction == "global"]
    ifaces = [i.nameif for i in m.named_ifaces()]

    def picks(ivs):
        out = []
        for lo, hi in ivs[:4]:
            if hi - lo > 2**24:      # 'any' - use a few representative hosts
                out += [ip2int("8.8.8.8"), ip2int("100.64.1.1")]
            else:
                out += sorted({lo, hi, (lo + hi) // 2})
        return out

    for acl, aces in m.acls.items():
        ings = [bound[acl]] if acl in bound else (ifaces if acl in glob else [])
        for ace in aces:
            atoms = m.ace_atoms(ace)
            for ing in ings:
                dsts = picks(m.ref_intervals(ace.dst))
                for dm in dnat_maps(m, ing):
                    dsts += [d for d in picks(dm.image(m.ref_intervals(ace.dst)))]
                for s in picks(m.ref_intervals(ace.src)):
                    for d in dsts:
                        for a in atoms[:6]:
                            proto = a.proto if a.proto != "ip" else 6
                            ports = [r[0] for r in (a.dports or [(80, 80)])] + [r[1] for r in (a.dports or [])]
                            sports = [a.sports[0][0], max(1, a.sports[0][0] - 1)] if a.sports else [40000]
                            for dp in set(ports) | {2222, 8022}:
                                for sport in sports:
                                    pk.append((ing, {"proto": proto, "src": s, "dst": d, "dport": dp, "sport": sport,
                                                     "itype": a.icmp_type if a.icmp_type is not None else 8, "icode": 0}))
    for n in m.nats:
        for ing in ([n.real_if] if n.real_if != "any" else ifaces):
            for s in picks(m.ref_intervals(n.real_src)):
                dl = picks(nat_ref_ivs(m, n.dst_mapped, n.mapped_if)) if n.dst_mapped else [ip2int("8.8.8.8")]
                for d in dl:
                    for dp in (22, 80, 443, 8022):
                        pk.append((ing, {"proto": 6, "src": s, "dst": d, "dport": dp, "sport": 40000,
                                         "itype": 8, "icode": 0}))
        if n.ntype == "static" and n.mapped_if != "any":
            for d in picks(nat_ref_ivs(m, n.mapped_src, n.mapped_if)):
                srcs = picks(m.ref_intervals(n.dst_real)) if n.dst_real else [ip2int("8.8.8.8")]
                for s in srcs:
                    for proto, dp in ((6, 22), (6, 80), (6, 443), (6, 2222), (17, 5060), (6, 8022)):
                        for sp in (40000, 22, 8022):
                            pk.append((n.mapped_if, {"proto": proto, "src": s, "dst": d, "dport": dp,
                                                     "sport": sp, "itype": 8, "icode": 0}))
    return pk


def verify_sample(path, npk=20000, out_dir=None, verbose=True, view=None, conv_kw=None):
    """view: for merged configs - dict(model, pan_txt, pan_map, forti_txt, forti_root, forti_map,
    noted={'ttl_protos', 'alg_keys'}, label) built by verify_merged()."""
    name = os.path.basename(path)
    _noted = (view or {}).get("noted", {})
    nt = lambda tag, kind: _noted.get(tag, {}).get(kind, set())
    if view:
        m = view["model"]
        pan_txt, pan_notes, pan_map = view["pan_txt"], [], view["pan_map"]
        for_txt, for_notes, for_map = view["forti_txt"], [], view["forti_map"]
    else:
        m = parse_asa(open(path, encoding="utf-8").read())
        kw = dict(conv_kw or {})
        mp, mf = kw.pop("if_map_pan", None), kw.pop("if_map_forti", None)
        tp, tf = kw.pop("trunk_pan", None), kw.pop("trunk_forti", None)
        pkw, fkw = dict(kw), dict(kw)
        if mp: pkw["if_map"] = mp
        if mf: fkw["if_map"] = mf
        if tp: pkw["trunk"] = tp
        if tf: fkw["trunk"] = tf
        pan_txt, pan_notes, pan_map = panos.convert(m, **pkw)
        for_txt, for_notes, for_map = fortios.convert(m, **fkw)
        res_maps = (pan_map, for_map)
    if out_dir and not view:
        base = os.path.join(out_dir, name.rsplit(".", 1)[0])
        open(base + ".panos.txt", "w", encoding="utf-8").write(pan_txt)
        open(base + ".fortios.txt", "w", encoding="utf-8").write(for_txt)
    res = {"sample": name, "warnings": len(m.warnings), "pan_notes": pan_notes, "forti_notes": for_notes,
           "maps": (pan_map, for_map)}
    if view:
        res["sample"] = view["label"]
    res["timers"] = timer_checks(m, pan_txt, for_txt, (view or {}).get("forti_root"),
                                 (view or {}).get("device_hc"), (view or {}).get("svc_prefix", ""))
    if not view:
        from .merge_check import pan_structure, forti_structure
        res["structure"] = [f"PAN: {e}" for e in pan_structure(pan_txt, "single")] + \
                           [f"Forti: {e}" for e in forti_structure(for_txt, "standalone")]
    res["lint_pan"] = lint_pan((view or {}).get("pan_lint_txt", pan_txt))
    res["lint_forti"] = lint_forti(for_txt, (view or {}).get("forti_lint_root", (view or {}).get("forti_root")))
    asa, pan, fgt = AsaSim(m), PanSim(pan_txt, pan_map), FortiSim(for_txt, for_map, (view or {}).get("forti_root"))
    # golden
    gres = []
    def safe(sim, ing, p):
        try:
            return sim.run(ing, p)
        except Exception as ex:
            return ("error", f"{type(ex).__name__}: {ex}")
    for ing, p, exp in GOLDEN.get(name, []):
        got = {"asa": safe(asa, ing, p), "pan": safe(pan, ing, p), "forti": safe(fgt, ing, p)}
        ok = {k: _match_expect(v, exp) for k, v in got.items()}
        if not ok["pan"] and p["proto"] == 132 and isinstance(got["pan"], tuple) and len(got["pan"]) >= 5 and \
                _match_expect(got["pan"][:5], exp[:5]):
            ok["pan"] = True          # PAN-OS: no SCTP timer conversion (reported)
        if not ok["pan"] and isinstance(got["pan"], tuple) and len(exp) > 5 and exp[5] == 0 and \
                len(got["pan"]) > 5 and got["pan"][5] == 604800 and _match_expect(got["pan"][:5], exp[:5]):
            ok["pan"] = True          # PAN-OS service override maximum instead of 'never' (reported)
        for k in ("pan", "forti"):     # value above the target maximum -> maximum written (reported)
            g = got[k]
            if not ok[k] and len(exp) > 5 and exp[0] == "allow" and exp[5] is not None and \
                    isinstance(g, tuple) and len(g) > 5 and g[5] in TARGET_MAX[k] and \
                    ((exp[5] == 0 and TARGET_MAX[k][g[5]]) or exp[5] > g[5]) and _match_expect(g[:5], exp[:5]):
                ok[k] = True
        for k in ("pan", "forti"):     # merged: device-wide timer conflict reported, not a defect
            if not ok[k] and (p["proto"] in nt(k, "ttl_protos") or any(
                    pr == p["proto"] and lo is not None and lo <= p.get("dport", -1) <= hi
                    for pr, lo, hi in nt(k, "ttl_ports"))) and isinstance(got[k], tuple) and \
                    len(exp) > 5 and _match_expect(got[k][:5], exp[:5]):
                ok[k] = True
        gres.append((ing, p, exp, got, ok))
    res["golden"] = gres
    # differential
    stats, mism = Counter(), []
    tp = targeted_packets(m)
    stats["targeted_packets"] = len(tp)
    xp = (view or {}).get("extra_packets", [])
    stats["cross_source_packets"] += len(xp) if view else 0
    for ing, p in tp + xp + random_packets(m, npk):
        a = asa.run(ing, p)
        if a[0] == "tobox":
            stats["skipped(to-the-box)"] += 1
            b = pan.run(ing, p)
            own_if = m.iface(ing).ip and ip2int(m.iface(ing).ip) == p["dst"]
            if b[0] == "tobox-allow" and own_if:
                stats["pan_tobox_own_if(mgmt-profile)"] += 1
            elif b[0] == "tobox-allow":
                stats["pan_tobox_opened"] += 1
                if len([x for x in mism if x[0] == "pan-tobox"]) < 5:
                    mism.append(("pan-tobox", ing, p, a, ("deny",) if False else b))
            continue
        stats["asa_" + a[0]] += 1
        if a[0] == "allow" and (a[2] != p["src"] or a[3] != p["dst"]):
            stats["asa_nat_translated"] += 1
        for tag, sim in (("pan", pan), ("forti", fgt)):
            try:
                b = sim.run(ing, p)
            except Exception as ex:   # a broken generated config must show up as a finding
                b = ("error", f"{type(ex).__name__}: {ex}")
            if a[0] == "allow" and len(a) > 5 and a[5] is None and b[0] == "allow":
                b = b[:5] + (None,)
            if tag == "pan" and b[0] == "allow" and b[:5] == a[:5] and p["proto"] == 132 and (len(b) < 6 or b[5] is None):
                stats["pan_sctp_timer_not_converted(noted)"] += 1   # PAN-OS: SCTP timers need SCTP security
                continue
            if tag == "pan" and b != a and b[:5] == a[:5] and len(a) > 5 and a[5] == 0 and b[5] == 604800:
                stats["pan_never_as_604800(noted)"] += 1     # PAN-OS override has no 'never'
                continue
            if b != a and clamped_to_max(tag, a, b):
                stats[f"{tag}_clamped_to_target_max(noted)"] += 1
                continue
            if b != a and b[:5] == a[:5] and (p["proto"] in nt(tag, "ttl_protos") or any(
                    pr == p["proto"] and lo is not None and lo <= p["dport"] <= hi for pr, lo, hi in nt(tag, "ttl_ports"))):
                stats[f"{tag}_merge_timer_conflict(noted)"] += 1
                continue
            if b != a:
                if asa.last_divert:
                    stats[f"{tag}_asa_nat_divert(noted)"] += 1
                    continue
                if any(pred(ing, p) for _, pred in KNOWN_LIMITS.get(name, [])):
                    stats[f"{tag}_known_limitation"] += 1
                    continue
                stats[f"{tag}_mismatch"] += 1
                if len([x for x in mism if x[0] == tag]) < 15:
                    mism.append((tag, ing, p, a, b))
    # ALG (inspect) comparison over every port any of the three platforms could tie an ALG to
    from netconv.plan import ALG_MAP, ASA_INSPECT_PORTS, FORTI_DEFAULT_HELPERS, inspections
    eff = inspections(m)[0]
    for key, (eng, helper, app) in ALG_MAP.items():
        cands = set(ASA_INSPECT_PORTS.get(eng, [])) | set(eff.get(eng, []))
        cands |= {(p, po, po) for h, p, po in FORTI_DEFAULT_HELPERS if h == helper or (key == "dns" and h == "dns-tcp")}
        if key == "sip":
            cands |= {(6, 5060, 5060), (17, 5060, 5060)}
        for proto, lo, hi in sorted(cands):
            for port in sorted({lo, hi}):
                a = asa.alg(key, proto, port)
                stats["alg_checks"] += 1
                for tag, sim in (("pan", pan), ("forti", fgt)):
                    b = sim.alg(key, proto, port)
                    if b == a:
                        continue
                    if tag == "forti" and b and not a and forti_default_helper(key, proto, port):
                        stats["forti_default_helper_kept(noted)"] += 1   # factory helpers are kept by design
                        continue
                    if key in nt(tag, "alg_keys"):
                        stats[f"{tag}_merge_alg_conflict(noted)"] += 1
                        continue
                    if tag == "pan" and b and not a and key not in ("sip", "skinny"):
                        stats["pan_alg_cannot_disable(noted)"] += 1
                        continue
                    if tag == "pan" and b and not a and key in ("sip", "skinny") and ASA_INSPECT_PORTS[eng] and \
                            (proto, port) not in {(p, x) for p, l, h in ASA_INSPECT_PORTS[eng] for x in (l, h)} and \
                            eng in eff:
                        stats["pan_alg_any_port(noted)"] += 1   # App-ID: ALG on whatever port the app uses
                        continue
                    stats[f"{tag}_alg_mismatch"] += 1
                    mism.append((tag + "-alg", key, {"proto": proto, "dport": port}, a, b))
    res["diff_stats"] = stats
    res["mismatches"] = mism
    # ALG golden: ASA sim and FortiOS must match; PAN-OS too except for ALGs it cannot disable
    for key, proto, port, exp in GOLDEN_ALG.get(name, []):
        got = {"asa": asa.alg(key, proto, port), "pan": pan.alg(key, proto, port), "forti": fgt.alg(key, proto, port)}
        ok = {k: v == exp for k, v in got.items()}
        if not ok["pan"] and got["pan"] and key not in ("sip", "skinny"):
            ok["pan"] = True
        ok = {k: (True if k != "asa" and key in nt(k, "alg_keys") else v) for k, v in ok.items()}
        if not ok["forti"] and got["forti"] and not exp and forti_default_helper(key, proto, port):
            ok["forti"] = True
        res["golden"].append(("ALG", {"key": key, "proto": proto, "dport": port}, ("alg-on" if exp else "alg-off",), got, ok))
    return res


def _match_expect(got, exp):
    if exp[0] != got[0]:
        return False
    if exp[0] != "allow":
        return True
    keys = ["egress", "src", "dst", "dport", "ttl"]
    for k, v in zip(keys, exp[1:]):
        if v is None:
            continue
        g = got[1 + keys.index(k)] if 1 + keys.index(k) < len(got) else None
        if k in ("src", "dst"):
            if isinstance(v, tuple) and v[0] == "ifaddr":
                if g != tuple(v):
                    return False
            elif isinstance(v, tuple):
                if g != ("pool", ip2int(v[0]), ip2int(v[1])):
                    return False
            elif g != ip2int(v):
                return False
        elif g != v:
            return False
    return True


def report(results):
    lines = []
    for r in results:
        lines.append(f"\n==================== {r['sample']} ====================")
        lines.append(f"parser warnings: {r['warnings']}")
        if r.get("timers"):
            lines.append(f"timer checks: {len(r['timers'])} errors")
            lines += ["   " + e for e in r["timers"]]
        elif "timers" in r:
            lines.append("timer checks (half-closed): OK")
        if "structure" in r and r["structure"]:
            lines.append(f"merge structure: {len(r['structure'])} errors")
            lines += ["   " + e for e in r["structure"][:20]]
        elif "structure" in r and r["sample"].startswith("MERGED"):
            lines.append("merge structure: OK")
        lines.append(f"lint PAN-OS : {'OK' if not r['lint_pan'] else str(len(r['lint_pan'])) + ' errors'}")
        lines += ["   " + e for e in r["lint_pan"][:20]]
        lines.append(f"lint FortiOS: {'OK' if not r['lint_forti'] else str(len(r['lint_forti'])) + ' errors'}")
        lines += ["   " + e for e in r["lint_forti"][:20]]
        g = r["golden"]
        ok_all = sum(all(x[4].values()) for x in g)
        lines.append(f"golden tests: {ok_all}/{len(g)} passed on all three (ASA sim / PAN / Forti)")
        for ing, p, exp, got, ok in g:
            flag = "PASS" if all(ok.values()) else "FAIL"
            if ing == "ALG":
                lines.append(f"  {flag} ALG {p['key']} {'tcp' if p['proto'] == 6 else 'udp'}/{p['dport']}  expect={exp[0]}")
                if flag == "FAIL":
                    lines += [f"       {k:5s} {'ok ' if ok[k] else 'NG '} {'on' if v else 'off'}" for k, v in got.items()]
                continue
            lines.append(f"  {flag} {fmt_pkt(ing, p)}  expect={exp[0]}{'->' + str(exp[1]) if len(exp) > 1 else ''}")
            if flag == "FAIL":
                for k in got:
                    lines.append(f"       {k:5s} {'ok ' if ok[k] else 'NG '} {fmt_res(got[k])}")
        s = r["diff_stats"]
        lines.append("differential: " + ", ".join(f"{k}={v}" for k, v in sorted(s.items())))
        for tag, ing, p, a, b in r["mismatches"]:
            if tag.endswith("-alg"):
                lines.append(f"  MISMATCH {tag}: {ing} {'tcp' if p['proto'] == 6 else 'udp'}/{p['dport']} "
                             f"asa={'on' if a else 'off'} {tag[:-4]}={'on' if b else 'off'}")
                continue
            lines.append(f"  MISMATCH {tag}: {fmt_pkt(ing, p)}\n      asa  : {fmt_res(a)}\n      {tag:5s}: {fmt_res(b)}")
        for n in r["pan_notes"]:
            lines.append(f"  note(PAN)  : {n}")
        for n in r["forti_notes"]:
            lines.append(f"  note(Forti): {n}")
    return "\n".join(lines)


# largest idle timer each target can express -> may it also stand for ASA 0 (= never)?
# PAN-OS: service override / UDP / TCP have no 'never'; FortiOS: udp-idle-timer has no 'never',
# session-ttl (default, port entries, policy) has - there ASA 0 must become 'never', not 2764800
TARGET_MAX = {"pan": {604800: True, 1599999: True, 15999999: True}, "forti": {86400: True, 2764800: False}}


def clamped_to_max(tag, a, b):
    """ASA idle timer above what the target accepts (or 0 = never where the target has no 'never'):
    the converter writes the target maximum and reports it - not a defect."""
    return (isinstance(a, tuple) and isinstance(b, tuple) and len(a) > 5 and len(b) > 5 and a[0] == "allow"
            and b[:5] == a[:5] and b[5] in TARGET_MAX[tag] and a[5] is not None
            and ((a[5] == 0 and TARGET_MAX[tag][b[5]]) or a[5] > b[5]))


def timer_checks(m, pan_txt, for_txt, forti_root=None, device_hc=None, svc_prefix=""):
    """Timers the packet simulators do not see: TCP half-closed (and the global TCP/UDP/ICMP values as
    written). Compares the ASA's effective values with what the generated configs set."""
    from .sims import forti_parse, pan_tokens
    errs = []
    h = m.timeout("half-closed")
    # merged configs: half-closed is device-wide, the merge uses the longest value of all sources
    hd = h if device_hc is None else device_hc
    cls_hc = {c.get("half_closed") for pm in m.policy_maps for _, c in m.policy_maps[pm] if "half_closed" in c}
    # FortiOS: system global tcp-halfclose-timer (1-86400, default 120); 0 (never) -> 86400
    root = forti_root if forti_root is not None else forti_parse(for_txt)
    fv = int(root.get("system global", {}).get("tcp-halfclose-timer", ["120"])[0])
    want = 86400 if hd == 0 else min(max(hd, 1), 86400)
    if fv != want:
        errs.append(f"Forti: tcp-halfclose-timer {fv} != ASA half-closed {h}s")
    # PAN-OS: deviceconfig timeout-tcp-half-closed (default 120) + every TCP service override
    pv, ov = 120, set()
    for line in pan_txt.splitlines():
        t = pan_tokens(line)[1:] if line.strip() else []
        if t[:4] == ["deviceconfig", "setting", "session", "timeout-tcp-half-closed"]:
            pv = int(t[4])
        if t and t[0] == "service" and "override" in t and "tcp" in t and t[1].startswith(svc_prefix):
            if "halfclose-timeout" not in t:
                errs.append(f"PAN: TCP service override without halfclose-timeout ({t[1]}) - the override "
                            f"default (120s) would apply instead of the ASA {h}s")
            else:
                ov.add(int(t[t.index("halfclose-timeout") + 1]))
    pwant = 604800 if h == 0 else min(max(h, 1), 604800)
    pdev = 604800 if hd == 0 else min(max(hd, 1), 604800)
    if pv != pdev:
        errs.append(f"PAN: timeout-tcp-half-closed {pv} != ASA half-closed {h}s")
    allowed = {pwant} | {604800 if v == 0 else v for v in cls_hc}
    if ov - allowed:
        errs.append(f"PAN: service override halfclose-timeout {sorted(ov - allowed)} not from the ASA "
                    f"(global {h}s, classes {sorted(cls_hc)})")
    # --- the other timers the packet simulators do not see (FortiOS)
    g = root.get("system global", {})
    e = m.timeout("embryonic")
    fe = int(g.get("tcp-halfopen-timer", ["10"])[0])
    if device_hc is None and fe != min(max(e, 1), 86400):
        errs.append(f"Forti: tcp-halfopen-timer {fe} != ASA embryonic default {e}s")
    svc = root.get("firewall service custom", {})
    for ak, fk in (("half_closed", "tcp-halfclose-timer"), ("embryonic", "tcp-halfopen-timer")):
        want_vals = {86400 if c[ak] == 0 else min(c[ak], 86400) for pm in m.policy_maps
                     for _, c in m.policy_maps[pm] if ak in c}
        got_vals = {int(v[fk][0]) for v in svc.values() if v and fk in v}
        if svc_prefix:
            got_vals = {int(v[fk][0]) for n, v in svc.items() if v and fk in v and n.startswith(svc_prefix)}
        if got_vals - want_vals:
            errs.append(f"Forti: service {fk} {sorted(got_vals - want_vals)} not from an ASA class")
        if want_vals - got_vals and device_hc is None and _class_has_tcp_allow(m, ak):
            errs.append(f"Forti: class {ak} {sorted(want_vals - got_vals)} not converted to service {fk}")
    if device_hc is None:
        sc = m.timeout("sctp")
        pe = [x for x in (root.get("system session-ttl", {}).get("port") or {}).values()
              if x and x.get("protocol", ["0"])[0] == "132"]
        if not pe or pe[0]["timeout"][0] != (str(sc) if sc else "never"):
            errs.append(f"Forti: SCTP session-ttl port entry {pe[0]['timeout'][0] if pe else 'missing'} != ASA sctp {sc}s")
        si = m.timeouts.get("sip-invite")
        from netconv.plan import inspections as _insp
        sipv = ((root.get("voip profile", {}).get("default") or {}).get("sip") or {}).get("provisional-invite-expiry-time")
        proxy = root.get("system settings", {}).get("default-voip-alg-mode", ["proxy-based"])[0] == "proxy-based"
        if si is not None and "sip" in _insp(m)[0] and proxy:
            if not sipv or int(sipv[0]) != min(max(si, 10), 3600):
                errs.append(f"Forti: provisional-invite-expiry-time {sipv} != ASA sip-invite {si}s")
        us = root.get("user setting", {})
        if m.uauth_used:
            mode = "inactivity" if "inactivity" in m.uauth else "absolute"
            sec = m.uauth.get(mode, m.timeout("uauth"))
            want = (str(min(max(-(-sec // 60), 1), 1440)), "idle-timeout" if mode == "inactivity" else "hard-timeout")
            if (us.get("auth-timeout", [""])[0], us.get("auth-timeout-type", [""])[0]) != want:
                errs.append(f"Forti: user setting auth-timeout {us} != ASA uauth {sec}s {mode}")
        elif us:
            errs.append("Forti: config user setting written although the ASA has no cut-through authentication")
    # --- TIME_WAIT (sysopt connection timewait), conn 0, PAN device timers
    tw = g.get("tcp-timewait-timer", ["1"])[0]
    if device_hc is None and tw != ("15" if m.sysopt_timewait else "1"):
        errs.append(f"Forti: tcp-timewait-timer {tw} but sysopt connection timewait is "
                    f"{'on' if m.sysopt_timewait else 'off'}")
    dflt = root.get("system session-ttl", {}).get("default", ["3600"])[0]
    cv = m.timeout("conn")
    if device_hc is None and dflt != ("never" if cv == 0 else str(min(max(cv, 300), 2764800))):
        errs.append(f"Forti: session-ttl default {dflt} != ASA conn {cv}s")
    dev = {}
    for line in pan_txt.splitlines():
        t = pan_tokens(line)[1:] if line.strip() else []
        if t[:3] == ["deviceconfig", "setting", "session"]:
            dev[t[3]] = int(t[4])
    if device_hc is None:
        u = m.timeout("udp")
        if dev.get("timeout-udp", 30) != (1599999 if u == 0 else min(u, 1599999)):
            errs.append(f"PAN: timeout-udp {dev.get('timeout-udp', 30)} != ASA udp {u}s (range 1-1,599,999)")
        if dev.get("timeout-tcp-time-wait", 15) != 15:
            errs.append(f"PAN: timeout-tcp-time-wait {dev['timeout-tcp-time-wait']} (ASA TIME_WAIT is 15 s or none)")
        if m.sysopt_timewait and "timeout-tcp-time-wait" not in dev:
            errs.append("PAN: sysopt connection timewait not converted to timeout-tcp-time-wait")
        if "sctp" in m.timeouts:
            sv = m.timeouts["sctp"]
            if dev.get("timeout-sctp") != (604800 if sv == 0 else min(sv, 604800)):
                errs.append(f"PAN: timeout-sctp {dev.get('timeout-sctp')} != ASA sctp {sv}s")
        ini, hs = dev.get("timeout-tcp-init", 5), dev.get("timeout-tcp-handshake", 10)
        if ini + hs != min(e, 120):
            errs.append(f"PAN: timeout-tcp-init {ini} + timeout-tcp-handshake {hs} != ASA embryonic {e}s")
    return errs


def _class_has_tcp_allow(m, ak):
    from netconv.plan import timeout_classes
    for pm in m.policy_maps:
        for c in timeout_classes(m, pm):
            if ak in c and c["specs"] and any(any(a.proto in (6, "ip") for a in sp[3]) for sp in c["specs"] if sp[0]):
                return True
    return False


def forti_default_helper(key, proto, port):
    """FortiGate factory session helper (kept on purpose) that applies to key/proto/port."""
    from netconv.plan import ALG_MAP, FORTI_DEFAULT_HELPERS
    helper = ALG_MAP[key][1]
    if key == "skinny":
        return False
    return any(h == helper and p == proto and po == port for h, p, po in FORTI_DEFAULT_HELPERS)


def cross_source_packets(m, others):
    """Traffic from this source's networks to the other sources' addresses (interface IPs, their
    subnets, NAT/VIP addresses, object hosts). On the original ASA it follows this ASA's own routes;
    after the merge it must not take a short cut into the other source (isolation check)."""
    from netconv.plan import nat_ref_ivs
    dsts = set()
    for o in others:
        for i in o.named_ifaces():
            if i.ip:
                ip = ip2int(i.ip)
                dsts |= {ip, ip + 1}
        for n in o.nat_ordered():
            for ref in (n.mapped_src, n.real_src, n.dst_mapped, n.dst_real):
                if ref is None:
                    continue
                try:
                    ivs = nat_ref_ivs(o, ref, n.mapped_if)
                except Exception:
                    continue
                for lo, hi in ivs[:3]:
                    if hi - lo < 2 ** 16:
                        dsts |= {lo, hi}
    pk = []
    for i in m.named_ifaces():
        if not i.ip:
            continue
        src = (ip2int(i.ip) & ~0xFF) + 77
        for d in sorted(dsts)[:60]:
            for proto, dport in ((6, 443), (6, 22), (17, 53), (1, None)):
                p = {"proto": proto, "src": src, "dst": d, "sport": 40000, "dport": dport or 0,
                     "itype": 8, "icode": 0}
                pk.append((i.nameif, p))
    return pk


MERGE_MODES = (("vsys", "vdom"), ("single", "single"))


def verify_merged(paths, npk=8000, out_dir=None, modes=MERGE_MODES, models=None, conv_kw=None):
    """Merge `paths` with every mode and verify each source through its view of the merged config."""
    from netconv.merge import merge
    from .merge_check import pan_view, pan_structure, forti_view, forti_structure
    from .sims import forti_parse
    models = models or [parse_asa(open(p, encoding="utf-8").read()) for p in paths]
    names = [m.hostname if m.hostname and m.hostname != "asa" else os.path.basename(p).rsplit(".", 1)[0]
             for m, p in zip(models, paths)]
    results = []
    for pmode, fmode in modes:
        ptxt, _, pviews, pc = merge(models, names, "pan", pmode, **(conv_kw or {}))
        ftxt, _, fviews, fc = merge(models, names, "forti", fmode, **(conv_kw or {}))
        if out_dir:
            open(os.path.join(out_dir, f"merged.{pmode}.panos.txt"), "w", encoding="utf-8").write(ptxt)
            open(os.path.join(out_dir, f"merged.{fmode}.fortios.txt"), "w", encoding="utf-8").write(ftxt)
        struct = [f"PAN({pmode}): {e}" for e in pan_structure(ptxt, pmode)] + \
                 [f"Forti({fmode}): {e}" for e in forti_structure(ftxt, fmode)]
        froot = forti_parse(ftxt)
        for i, p in enumerate(paths):
            pv, fv = pviews[i], fviews[i]
            view = {"model": models[i], "pan_txt": pan_view(ptxt, pv["vsys"], pv["vr"]), "pan_map": pv["if_map"],
                    "forti_txt": ftxt, "forti_root": forti_view(froot, fv["vdom"], fv["vrf"]),
                    "forti_map": fv["if_map"], "noted": {"pan": pc, "forti": fc},
                    "svc_prefix": f"{pv['tag']}-" if pmode == "single" else "",
                    "device_hc": (0 if any(x.timeout("half-closed") == 0 for x in models)
                                  else max(x.timeout("half-closed") for x in models)),
                    # single vsys / single VDOM: names are checked against the whole merged config
                    **({"pan_lint_txt": ptxt} if pmode == "single" else {}),
                    **({"forti_lint_root": froot} if fmode == "single" else {}),
                    "label": f"MERGED pan:{pmode} forti:{fmode} :: {os.path.basename(p)} (tag {pv['tag']})"}
            view["extra_packets"] = cross_source_packets(models[i], [x for j, x in enumerate(models) if j != i])
            r = verify_sample(p, npk=npk, verbose=False, view=view)
            r["structure"] = struct if i == 0 else []
            results.append(r)
    return results


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    out_dir = "out"
    os.makedirs(out_dir, exist_ok=True)
    kw = {"if_mode": "vlan"} if "--vlan" in sys.argv else {}
    if "--merge" in sys.argv:
        results = verify_merged(args, out_dir=out_dir, conv_kw=kw)
    else:
        results = [verify_sample(p, out_dir=out_dir, conv_kw=kw) for p in args]
    txt = report(results)
    try:
        print(txt)
    except UnicodeEncodeError:
        print(txt.encode('ascii', 'replace').decode())
    open(os.path.join(out_dir, "verification_report.txt"), "w", encoding="utf-8").write(txt + "\n")
    bad = any(r["lint_pan"] or r["lint_forti"] or r["mismatches"] or r.get("structure") or r.get("timers") or
              not all(all(x[4].values()) for x in r["golden"]) for r in results)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
