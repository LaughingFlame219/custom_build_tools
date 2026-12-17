"""Mutation test: inject deliberate bugs into the converter and confirm the verification
harness detects each one (lint error, golden failure or differential mismatch)."""
import glob
import re
from contextlib import contextmanager
from netconv import panos, fortios, asa as asa_mod, common, plan as plan_mod
from . import run


@contextmanager
def patch(obj, attr, new):
    old = getattr(obj, attr)
    setattr(obj, attr, new)
    try:
        yield
    finally:
        setattr(obj, attr, old)


def post_text(module, fn):
    """Wrap module.convert so the generated text is edited by fn."""
    orig = module.convert

    def conv(m, if_map=None):
        t, n, mp = orig(m, if_map)
        return fn(t), n, mp
    return patch(module, "convert", conv)


def mut_dns_tcp_ignored():
    """The converters forget DNS over TCP although the DNS inspection map has 'tcp-inspection'."""
    from contextlib import ExitStack
    orig = plan_mod.inspections

    def insp(m):
        eff, notes = orig(m)
        if "dns" in eff:
            eff["dns"] = [x for x in eff["dns"] if x != plan_mod.DNS_TCP]
        return eff, notes
    st = ExitStack()
    for mod in (fortios, panos):
        st.enter_context(patch(mod, "inspections", insp))
    return st


def mut_pan_no_nat_dst():          # forget PAN pre-NAT destination
    o = panos.dnat_maps
    return patch(panos, "dnat_maps", lambda m, ing: [])


def mut_pan_no_intrazone():
    return post_text(panos, lambda t: "\n".join(l for l in t.splitlines() if "intrazone-deny" not in l) + "\n")


def mut_pan_drop_srcport():
    return post_text(panos, lambda t: re.sub(r" source-port \S+", "", t))


def mut_pan_nat_to_mapped_if():    # the bug found during development
    return post_text(panos, lambda t: t.replace("from inside to WAN source obj-10.1.1.5",
                                                "from inside to ASA-SERVERS source obj-10.1.1.5"))


def mut_forti_seclevel_any():
    def f(t):
        out, in_pol, name = [], False, ""
        for l in t.splitlines():
            if 'seclevel' in l and "set name" in l:
                in_pol = True
            elif in_pol and "set dstintf" in l:
                l = '        set dstintf "any"'
                in_pol = False
            out.append(l)
        return "\n".join(out) + "\n"
    return post_text(fortios, f)


def mut_forti_snat_reverse_order():
    def f(t):
        head, sep, rest = t.partition("config firewall central-snat-map\n")
        if not sep:
            return t
        body, _, tail = rest.partition("\nend")
        ents = re.findall(r"    edit \d+\n.*?    next", body, re.S)
        ents = ents[::-1]
        ents = [re.sub(r"edit \d+", f"edit {i+1}", e, count=1) for i, e in enumerate(ents)]
        return head + sep + "\n".join(ents) + "\nend" + tail
    return post_text(fortios, f)


def mut_forti_vip_port_swap():
    def f(t):
        return re.sub(r"set extport (\d+)\n(\s+)set mappedport (\d+)",
                      lambda m: f"set extport {m.group(3)}\n{m.group(2)}set mappedport {m.group(1)}", t)
    return post_text(fortios, f)


def mut_forti_missing_addr_def():
    return post_text(fortios, lambda t: t.replace('    edit "dns-server"\n        set subnet 192.168.0.53 255.255.255.255\n    next\n', ""))


def mut_parser_neq_as_eq():         # shared-parser bug: differential cannot see it, golden must
    orig = common.parse_port_op

    def bad(tokens, i):
        if tokens[i] == "neq":
            return [(common.port_num(tokens[i + 1]),) * 2], i + 2
        return orig(tokens, i)
    return patch(asa_mod, "parse_port_op", bad)


def mut_kerberos_88():               # the pre-research value
    return patch(common, "PORTS", dict(common.PORTS, kerberos=88))


def mut_twice_service_old():         # old interpretation: direction from 'destination' clause
    from netconv import plan, panos as pm, fortios as fm
    import verify.sims as sm
    orig = plan.twice_service

    def old(m, n):
        r = orig(m, n)
        if r and r["kind"] == "src":   # treat 'real mapped' as 'mapped real'
            r = dict(r, real=r["mapped"], mapped=r["real"])
        return r
    from contextlib import ExitStack
    st = ExitStack()
    for mod in (plan, pm, fm):
        st.enter_context(patch(mod, "twice_service", old))
    return st


def mut_no_abbrev():                 # 'perm' no longer understood
    return patch(asa_mod, "_expand", lambda tok, word, n: tok)


def mut_literal_as_host():           # mapped literal IP treated as a single host
    return patch(asa_mod, "_literal_like", lambda m, tok, ref: asa_mod._nat_addr(m, tok))


def mut_zone_drop():                 # route-based destination zone computation loses a zone
    from netconv import plan, panos as pm, fortios as fm
    from contextlib import ExitStack
    orig = plan.egress_zones

    def bad(m, ivs):
        z = orig(m, ivs)
        return set(sorted(z)[:1]) if z and len(z) > 1 else z
    st = ExitStack()
    for mod in (pm, fm):
        st.enter_context(patch(mod, "egress_zones", bad))
    return st


def mut_no_pat_pool_order():         # ignore 'nat ... 2 source' insertion position
    orig = asa_mod.Model.nat_ordered

    def bad(self):
        saved = [(n, n.position) for n in self.nats]
        for n, _ in saved:
            n.position = None
        try:
            return orig(self)
        finally:
            for n, pos in saved:
                n.position = pos
    return patch(asa_mod.Model, "nat_ordered", bad)


def mut_pan_no_override():          # service timeout override lost
    return post_text(panos, lambda t: "\n".join(l for l in t.splitlines() if " override yes " not in l) + "\n")


def mut_forti_no_policy_ttl():       # per-policy session-ttl lost
    return post_text(fortios, lambda t: "\n".join(l for l in t.splitlines() if "set session-ttl" not in l) + "\n")


def mut_mpf_global_first():          # wrong MPF precedence: global policy before interface policy
    from netconv import plan
    orig = plan.policy_chain

    def bad(m, ingress, egress):
        ch = orig(m, ingress, egress)
        return ch[::-1]
    return patch(plan, "policy_chain", bad)


def mut_pan_inherit_app_timeout():   # leave idle timers to App-ID (no service override pin)
    orig = panos.convert
    return patch(panos, "convert", lambda m, if_map=None, dst_zone="route": orig(m, if_map, dst_zone, "inherit"))


def mut_no_asa_default_timeouts():   # only explicit 'timeout' lines converted (ASA defaults forgotten)
    return patch(asa_mod.Model, "timeout", lambda self, k: self.timeouts[k] if k in self.timeouts else {"conn": 3600, "udp": 180, "icmp": 60, "half-closed": 120}.get(k, asa_mod.Model.TIMEOUT_DEFAULTS.get(k)))


def _drop_block(t, header):
    out, skip, depth = [], False, 0
    for l in t.splitlines():
        if l == header:
            skip, depth = True, 0
        if skip:
            if l.strip().startswith("config "):
                depth += 1
            elif l.strip() == "end":
                depth -= 1
                if depth == 0:
                    skip = False
            continue
        out.append(l)
    return "\n".join(out) + "\n"


def mut_forti_no_session_helper():   # FortiOS factory session helpers left untouched
    return post_text(fortios, lambda t: _drop_block(t, "config system session-helper"))


def mut_forti_no_voip():             # 'no inspect sip' not reflected on FortiOS
    return post_text(fortios, lambda t: _drop_block(t, "config voip profile")
                     .replace("    set default-voip-alg-mode kernel-helper-based\n", ""))


def mut_pan_no_alg_override():
    return post_text(panos, lambda t: "\n".join(l for l in t.splitlines() if "alg-override" not in l) + "\n")


def mut_inspect_port_class_ignored():  # 'class ... match port' inspection treated as default ports
    from netconv import plan
    orig = plan.inspections

    def bad(m):
        saved = dict(m.class_maps)
        m.class_maps.update({k: ("default-inspection",) for k, v in saved.items() if v[0] == "port"})
        try:
            return orig(m)
        finally:
            m.class_maps.clear(); m.class_maps.update(saved)
    from contextlib import ExitStack
    import verify.sims as sm
    st = ExitStack()
    for mod in (plan, fortios, panos, sm):
        if hasattr(mod, "inspections"):
            st.enter_context(patch(mod, "inspections", bad))
    return st


@contextmanager
def src_mutant(module, old, new):
    """Re-compile `module` with one source edit (for code paths that cannot be monkeypatched)."""
    import inspect
    src = inspect.getsource(module)
    assert old in src, old
    saved = dict(module.__dict__)
    exec(compile(src.replace(old, new, 1), module.__file__, "exec"), module.__dict__)
    try:
        yield
    finally:
        module.__dict__.clear()
        module.__dict__.update(saved)



MUTANTS = [
    ("Forti: sysopt connection timewait not converted",
     lambda: src_mutant(fortios, "        if m.sysopt_timewait:\n            self.glob.append(\"tcp-timewait-timer 15\")", "        if False:\n            pass")),
    ("Forti: timeout conn 0 written as 2764800 instead of never",
     lambda: post_text(fortios, lambda t: t.replace("    set default never", "    set default 2764800"))),
    ("PAN: timeout-udp above the PAN-OS limit (old 15,999,999 clamp)",
     lambda: src_mutant(panos, '("udp", "timeout-udp", 1599999, 30)', '("udp", "timeout-udp", 15999999, 30)')),
    ("PAN: sysopt connection timewait not converted",
     lambda: post_text(panos, lambda t: "\n".join(l for l in t.splitlines() if "timeout-tcp-time-wait" not in l) + "\n")),
    ("PAN: timeout sctp not converted",
     lambda: post_text(panos, lambda t: "\n".join(l for l in t.splitlines() if "timeout-sctp" not in l) + "\n")),
    ("PAN: embryonic not converted (TCP init/handshake left at 5+10)",
     lambda: post_text(panos, lambda t: "\n".join(l for l in t.splitlines() if "timeout-tcp-init" not in l
                                                  and "timeout-tcp-handshake" not in l) + "\n")),
    ("DNS map tcp-inspection ignored (no TCP/53 inspection)", mut_dns_tcp_ignored),
    ("Forti: tcp-halfopen-timer (ASA embryonic 30s) not converted",
     lambda: post_text(fortios, lambda t: "\n".join(l for l in t.splitlines() if "tcp-halfopen-timer 30" not in l) + "\n")),
    ("Forti: per-class half-closed/embryonic service timers dropped",
     lambda: src_mutant(fortios, "            if st:\n                cls = dict(cls, _svc_timers=st)", "            pass")),
    ("inspected control timers (sip/h225) ignored",
     lambda: src_mutant(plan_mod, "    if inspect_timer_classes(m):\n        chain.append(INSPECT_PM)", "    pass")),
    ("Forti: inspected control timers not turned into port entries",
     lambda: src_mutant(fortios, "for cls in (timeout_classes(m, gpm) if gpm else []) + inspect_timer_classes(m):", "for cls in (timeout_classes(m, gpm) if gpm else []):")),
    ("Forti: SCTP port entry missing",
     lambda: src_mutant(fortios, "        entries.append((132, 0, 65535, sc if sc else \"never\"))", "        pass")),
    ("Forti: uauth not converted",
     lambda: src_mutant(fortios, "        if not m.uauth_used:\n            return", "        return")),
    ("Forti: sip-invite not converted",
     lambda: src_mutant(fortios, "        if sip and si is not None:", "        if False:")),
    ("plan: atoms_intersect loop-variable bug reintroduced",
     lambda: src_mutant(plan_mod, "    for x0 in xs:\n        for y0 in ys:\n            x, y = (y0, x0) if x0.proto == \"ip\" else (x0, y0)    # never rebind the loop variable",
                        "    for x in xs:\n        for y in ys:\n            if x.proto == \"ip\":\n                x, y = y, x")),
    ("Forti: half-closed timer not converted",
     lambda: post_text(fortios, lambda t: "\n".join(l for l in t.splitlines() if "tcp-halfclose-timer" not in l) + "\n")),
    ("PAN: half-closed timer not converted",
     lambda: post_text(panos, lambda t: "\n".join(l for l in t.splitlines() if "timeout-tcp-half-closed" not in l) + "\n")),
    ("PAN: service override without halfclose-timeout",
     lambda: post_text(panos, lambda t: t.replace(" halfclose-timeout ", " timewait-timeout "))),
    ("parser: timeout abbreviations not expanded",
     lambda: src_mutant(asa_mod, "if len(pre) == 1 or (k in TIMEOUT_KEYWORDS):", "if False:")),
    ("Forti TTL: global port classes not turned into per-port entries",
     lambda: src_mutant(fortios, 'if cls["name"] not in self.port_classes or "idle" not in cls:', "if True:")),
    ("PAN TTL: class without idle skipped (precedence lost)",
     lambda: src_mutant(panos, 'cls = {k: v for k, v in cls.items() if k not in ("embryonic", "dcd")}', "continue")),
    ("Forti TTL: class without idle skipped (precedence lost)",
     lambda: src_mutant(fortios, 'cls = dict(cls, idle={6: m.timeout("conn"), 17: m.timeout("udp")}, pinned=True)', "continue")),
    ("Forti TTL: idle 0 clamped to the maximum instead of never",
     lambda: src_mutant(fortios, "            if v == 0:\n                v = \"never\"", "            if v == 0:\n                v = 2764800")),
    ("Forti: session-helper table not rewritten", mut_forti_no_session_helper),
    ("Forti: SIP ALG (voip) settings dropped", mut_forti_no_voip),
    ("PAN: alg-override dropped", mut_pan_no_alg_override),
    ("inspect: 'match port' class ignored", mut_inspect_port_class_ignored),
    ("PAN: idle timers left to App-ID (no pin)", mut_pan_inherit_app_timeout),
    ("ASA default timeouts not converted", mut_no_asa_default_timeouts),
    ("PAN: service timeout override dropped", mut_pan_no_override),
    ("Forti: policy session-ttl dropped", mut_forti_no_policy_ttl),
    ("MPF: global policy checked before interface policy", mut_mpf_global_first),
    ("PAN: pre-NAT destination ignored", mut_pan_no_nat_dst),
    ("PAN: intrazone deny rules dropped", mut_pan_no_intrazone),
    ("PAN: service source-port dropped", mut_pan_drop_srcport),
    ("PAN: twice-NAT 'to' zone = ASA mapped if", mut_pan_nat_to_mapped_if),
    ("Forti: seclevel policy dstintf=any", mut_forti_seclevel_any),
    ("Forti: central-snat order reversed", mut_forti_snat_reverse_order),
    ("Forti: VIP extport/mappedport swapped", mut_forti_vip_port_swap),
    ("Forti: address definition missing", mut_forti_missing_addr_def),
    ("ASA parser: 'neq' parsed as 'eq'", mut_parser_neq_as_eq),
    ("ASA ports: kerberos=88 (pre-research)", mut_kerberos_88),
    ("twice NAT: source-port service order swapped", mut_twice_service_old),
    ("ASA parser: 'perm' abbreviation ignored", mut_no_abbrev),
    ("NAT: literal mapped IP as host (not subnet)", mut_literal_as_host),
    ("dst zones from routing lose a zone", mut_zone_drop),
    ("twice NAT: line-number insertion ignored", mut_no_pat_pool_order),
]


from netconv import merge as merge_mod
MERGE_MUTANTS = [
    ("merge PAN single: zone 'any' not limited to the source",
     lambda: src_mutant(merge_mod, 'if kw in t and t[t.index(kw) + 1] == "any":', "if False:")),
    ("merge Forti single: interface 'any' not limited",
     lambda: src_mutant(merge_mod, """if re.match(r'set (srcintf|dstintf|extintf) "any"$', st):""", "if False:")),
    ("merge PAN: one shared virtual router",
     lambda: src_mutant(merge_mod, 'vr = f"vr-{tag}"', 'vr = "vr-shared"')),
    ("merge Forti single: no VRF per source",
     lambda: src_mutant(merge_mod, 'out.append(l[: len(l) - len(l.lstrip())] + f"set vrf {i}")', "pass")),
    ("merge Forti vdom: interfaces left in root",
     lambda: src_mutant(merge_mod, """f'set vdom "{s["tag"] if mode == "vdom" else "root"}"'""", """'set vdom "root"'""")),
    ("merge PAN vsys: interfaces not imported",
     lambda: src_mutant(merge_mod, 'vsys_lines.append(["vsys", vsys, "import", "network", "interface", "["] +',
                        'vsys_lines.append(["vsys", vsys, "display-name", tag] if True else [] + ["["] +')),
    ("merge: interface numbering restarts per source",
     lambda: src_mutant(merge_mod, "        taken |= src_ifs\n", "        pass\n")),
]
from netconv import ifplan as ifplan_mod
VLAN_MUTANTS = [
    ("VLAN: ids not shared between merged sources",
     lambda: src_mutant(ifplan_mod, "shared = used.setdefault(key, set())", "shared = set()")),
    ("VLAN: collision check skipped",
     lambda: src_mutant(ifplan_mod, "if vid is not None and vid not in shared and 1 <= vid <= 4094:",
                        "if vid is not None:")),
    ("VLAN: interface left on trunk port as untagged",
     lambda: src_mutant(ifplan_mod, 'i.hw = f"{trunks[port or trunk or \'\']}.{vid}"',
                        'i.hw = f"{trunks[port or trunk or \'\']}"')),
]
MERGE_SET = ["samples/03_edge_cases.cfg", "samples/02_forum_composite.cfg", "samples/06_jp_inetfw_ha.cfg", "samples/12_timeouts_mpf.cfg"]


def detected(results):
    why = []
    for r in results:
        if r.get("timers"):
            why.append(f"{r['sample'][:40]}:timers")
        if r.get("structure"):
            why.append(f"{r['sample'][:40]}:structure")
        if r["lint_pan"] or r["lint_forti"]:
            why.append(f"{r['sample']}:lint")
        if not all(all(x[4].values()) for x in r["golden"]):
            why.append(f"{r['sample']}:golden")
        if r["mismatches"]:
            why.append(f"{r['sample']}:diff({len(r['mismatches'])}+)")
    return why


def main():
    import sys
    samples = sorted(glob.glob("samples/*.cfg"))
    killed = 0
    if "--merge" in sys.argv:          # merge mutants only
        globals()["MUTANTS"] = []
    else:
        base = detected([run.verify_sample(s, npk=4000) for s in samples])
        print(f"baseline (no mutation): {'clean' if not base else base}")
    for name, mk in MUTANTS:
        with mk():
            why = detected([run.verify_sample(s, npk=4000) for s in samples])
        killed += bool(why)
        print(f"  {'KILLED  ' if why else 'SURVIVED'} {name:45s} {', '.join(why)}")
    total = len(MUTANTS)
    if "--merge" in __import__("sys").argv or "--all" in __import__("sys").argv:
        base = detected(run.verify_merged(MERGE_SET, npk=2000))
        print(f"merge baseline: {'clean' if not base else base}")
        for name, mk in MERGE_MUTANTS:
            with mk():
                why = detected(run.verify_merged(MERGE_SET, npk=2000))
            killed += bool(why)
            print(f"  {'KILLED  ' if why else 'SURVIVED'} {name:45s} {', '.join(sorted(set(why)))[:200]}")
        total += len(MERGE_MUTANTS)
        kw = {"if_mode": "vlan"}
        dup = ["samples/03_edge_cases.cfg", "samples/03_edge_cases.cfg", "samples/06_jp_inetfw_ha.cfg"]
        base = detected(run.verify_merged(dup, npk=2000, conv_kw=kw))
        print(f"vlan baseline: {'clean' if not base else base}")
        for name, mk in VLAN_MUTANTS:
            with mk():
                why = detected(run.verify_merged(dup, npk=2000, conv_kw=kw) +
                               [run.verify_sample("samples/03_edge_cases.cfg", npk=2000, conv_kw=kw)])
            killed += bool(why)
            print(f"  {'KILLED  ' if why else 'SURVIVED'} {name:45s} {', '.join(sorted(set(why)))[:200]}")
        total += len(VLAN_MUTANTS)
    print(f"mutation score: {killed}/{total}")


if __name__ == "__main__":
    main()
