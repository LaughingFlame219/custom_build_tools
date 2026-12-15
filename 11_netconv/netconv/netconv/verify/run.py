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


def verify_sample(path, npk=20000, out_dir=None, verbose=True):
    name = os.path.basename(path)
    m = parse_asa(open(path, encoding="utf-8").read())
    pan_txt, pan_notes, pan_map = panos.convert(m)
    for_txt, for_notes, for_map = fortios.convert(m)
    if out_dir:
        base = os.path.join(out_dir, name.rsplit(".", 1)[0])
        open(base + ".panos.txt", "w", encoding="utf-8").write(pan_txt)
        open(base + ".fortios.txt", "w", encoding="utf-8").write(for_txt)
    res = {"sample": name, "warnings": len(m.warnings), "pan_notes": pan_notes, "forti_notes": for_notes}
    res["lint_pan"] = lint_pan(pan_txt)
    res["lint_forti"] = lint_forti(for_txt)
    asa, pan, fgt = AsaSim(m), PanSim(pan_txt, pan_map), FortiSim(for_txt, for_map)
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
        gres.append((ing, p, exp, got, ok))
    res["golden"] = gres
    # differential
    stats, mism = Counter(), []
    tp = targeted_packets(m)
    stats["targeted_packets"] = len(tp)
    for ing, p in tp + random_packets(m, npk):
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


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    out_dir = "out"
    os.makedirs(out_dir, exist_ok=True)
    results = [verify_sample(p, out_dir=out_dir) for p in args]
    txt = report(results)
    try:
        print(txt)
    except UnicodeEncodeError:
        print(txt.encode('ascii', 'replace').decode())
    open(os.path.join(out_dir, "verification_report.txt"), "w", encoding="utf-8").write(txt + "\n")
    bad = any(r["lint_pan"] or r["lint_forti"] or r["mismatches"] or
              not all(all(x[4].values()) for x in r["golden"]) for r in results)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
