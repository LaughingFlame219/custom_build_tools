"""ASA model -> PAN-OS configuration-mode 'set' commands (single vsys)."""
from .common import Namer, int2ip, mask2len, fmt_ranges, interval_to_cidrs
from .plan import (inspect_map_notes, policy_layout, dnat_maps, route_lookup, nat_ref_ivs, twice_service, egress_zones,
                   timeout_slices, PolicyEntry, inspections, ALG_MAP)


def q(s):
    s = str(s)
    if any(c in s for c in ' "[];') or s == "":
        return '"' + s.replace('"', "'") + '"'
    return s


def lst(items):
    items = list(dict.fromkeys(items))
    if len(items) == 1:
        return q(items[0])
    return "[ " + " ".join(q(i) for i in items) + " ]"


class PanGen:
    def __init__(self, m, if_map=None, dst_zone="route", app_timeout="pin", name_prefix="", taken=()):
        self.app_timeout = app_timeout
        self.taken = set(taken)
        self._name_prefix = name_prefix
        self.m = m
        self.dst_zone = dst_zone
        self.out = []
        self.notes = []
        self.addr_names = Namer(63, r"[^A-Za-z0-9_.\- ]", reserved=("any",), first=r"[A-Za-z0-9]")
        self.svc_names = Namer(63, r"[^A-Za-z0-9_.\- ]", reserved=("any", "application-default",
                                                                    "service-http", "service-https"),
                               first=r"[A-Za-z0-9]")
        self.app_names = Namer(31, reserved=("any",), first=r"[A-Za-z0-9]")
        self.zone_names = Namer(31, r"[^A-Za-z0-9_.\- ]", first=r"[A-Za-z0-9]")
        self.rule_names = Namer(63, r"[^A-Za-z0-9_\- ]", first=r"[A-Za-z0-9]")
        self.defined_addr = set()
        self.defined_svc = {}
        self.defined_app = set()
        self.if_map = self._build_if_map(if_map or {})

    # ------------------------------------------------------------ interfaces
    def _build_if_map(self, user):
        """ASA hw name -> PAN interface. Physical ports -> ethernet1/N (in order of appearance),
        Port-channelN -> aeN, RedundantN -> next free aeN (PAN-OS has no 'redundant' type)."""
        m = self.m
        self.hw_map, k = dict(user), 1
        ae_used = {int(v[2:]) for v in list(user.values()) + list(self.taken) if v.startswith("ae") and v[2:].isdigit()}
        def phys(hw):
            nonlocal k
            if hw not in self.hw_map:
                while f"ethernet1/{k}" in self.hw_map.values() or f"ethernet1/{k}" in self.taken:
                    k += 1
                self.hw_map[hw] = f"ethernet1/{k}"
                k += 1
            return self.hw_map[hw]
        self.aggregates = {}
        for i in m.interfaces:
            parent = i.hw.partition(".")[0]
            if parent in self.hw_map or not (i.nameif or i.members or i.channel_group):
                continue
            if parent.startswith("Port-channel"):
                n = int(parent[len("Port-channel"):])
                while n in ae_used and f"ae{n}" in self.taken:
                    n += 1
                self.hw_map[parent] = f"ae{n}"
                ae_used.add(n)
            elif parent.startswith("Redundant"):
                n = 1
                while n in ae_used:
                    n += 1
                ae_used.add(n)
                self.hw_map[parent] = f"ae{n}"
                self.notes.append(f"{parent} (ASA redundant interface) mapped to aggregate {self.hw_map[parent]} "
                                  f"without LACP - PAN-OS has no active/standby redundant interface type")
            elif i.channel_group is None:
                phys(parent)
        for i in m.interfaces:      # aggregate members
            parent = i.hw.partition(".")[0]
            if parent.startswith(("Port-channel", "Redundant")) and i.members:
                self.aggregates[parent] = i
                for mem in i.members:
                    phys(mem)
        res = {}
        for i in m.named_ifaces():
            if i.hw in user:
                res[i.nameif] = user[i.hw]
                continue
            parent, _, sub = i.hw.partition(".")
            base = self.hw_map[parent]
            vlan = i.vlan or (int(sub) if sub.isdigit() else None)
            res[i.nameif] = f"{base}.{vlan}" if sub else base
            if parent.lower().startswith("vlan"):
                self.notes.append(f"ASA SVI '{i.hw}' ({i.nameif}) mapped to {base}; check physical cabling")
        return res

    def zone(self, nameif):
        return "any" if nameif == "any" else self.zone_names.get(nameif)

    def emit(self, s):
        self.out.append("set " + s)

    def gen_network(self):
        m = self.m
        vr_ifs = []
        for hw, agg in self.aggregates.items():
            ae = self.hw_map[hw]
            for mem in agg.members:
                self.emit(f"network interface ethernet {self.hw_map[mem]} aggregate-group {ae}")
            if hw.startswith("Port-channel") and agg.lacp_mode in ("active", "passive"):
                self.emit(f"network interface aggregate-ethernet {ae} layer3 lacp enable yes mode {agg.lacp_mode}")
        for i in m.named_ifaces():
            eth = self.if_map[i.nameif]
            parent, _, sub = eth.partition(".")
            kind = "aggregate-ethernet" if parent.startswith("ae") else "ethernet"
            base = f"network interface {kind} {parent} layer3"
            if sub:
                base += f" units {eth}"
                self.emit(f"{base} tag {sub}")
            if i.addr_mode == "dhcp":
                self.emit(f"{base} dhcp-client enable yes create-default-route {'yes' if i.setroute else 'no'}")
            elif i.addr_mode == "pppoe":
                g = m.vpdn.get(i.pppoe_group or "", {})
                self.emit(f"{base} pppoe enable yes")
                if g.get("localname"):
                    self.emit(f"{base} pppoe username {q(g['localname'])}")
                auth = {"chap": "CHAP", "pap": "PAP"}.get(g.get("auth", ""), "auto")
                self.emit(f"{base} pppoe authentication {auth}")
                self.emit(f"{base} pppoe create-default-route {'yes' if i.setroute else 'no'}")
                if i.ip:
                    self.emit(f"{base} pppoe static-address ip {i.ip}/{mask2len(i.mask)}")
                self.notes.append(f"PPPoE password for {eth} is not converted - set it on the firewall")
            elif i.ip:
                self.emit(f"{base} ip {i.ip}/{mask2len(i.mask)}")
            if i.mtu:
                self.emit(f"{base} mtu {i.mtu}")
            self.emit(f"{base} comment {q((i.nameif + ' ' + i.desc).strip())}")
            if i.shutdown:
                self.notes.append(f"interface {i.hw} was shutdown on ASA - disable {eth} manually if needed")
            self.emit(f"zone {self.zone(i.nameif)} network layer3 {eth}")
            vr_ifs.append(eth)
        if vr_ifs:
            self.emit(f"network virtual-router default interface {lst(vr_ifs)}")
        for n, r in enumerate(m.routes, 1):
            if r.dynamic:
                continue
            eth = self.if_map.get(r.nameif)
            if not eth:
                self.notes.append(f"route via unknown interface '{r.nameif}' skipped")
                continue
            self.emit(f"network virtual-router default routing-table ip static-route route-{n} "
                      f"interface {eth} nexthop ip-address {r.gw} destination {r.net}/{mask2len(r.mask)} "
                      f"metric {max(1, r.metric) * 10}")

    # ------------------------------------------------------------ addresses
    def addr_obj(self, o, key=None):
        name = self.addr_names.get(key or ("obj:" + o.name), o.name.replace("_", "-", 1)
                                   if key and key.startswith(("inline:", "nat:")) else o.name)
        if name not in self.defined_addr:
            self.defined_addr.add(name)
            if o.kind == "host":
                self.emit(f"address {q(name)} ip-netmask {o.v1}/32")
            elif o.kind == "subnet":
                self.emit(f"address {q(name)} ip-netmask {o.v1}/{mask2len(o.v2)}")
            elif o.kind == "range":
                self.emit(f"address {q(name)} ip-range {o.v1}-{o.v2}")
            elif o.kind == "fqdn":
                self.emit(f"address {q(name)} fqdn {o.v1}")
            if getattr(o, "desc", ""):
                self.emit(f"address {q(name)} description {q(o.desc[:1023])}")
        return name

    def addr(self, ref):
        k = ref[0]
        m = self.m
        if k == "any":
            return "any"
        if k == "inline":
            return self.addr_obj(ref[1], "inline:" + ref[1].name)
        if k == "obj":
            return self.addr_obj(m.addr_objs[ref[1]])
        if k == "iface":
            i = m.iface(ref[1])
            from .asa import AddrObj
            return self.addr_obj(AddrObj(f"IF_{i.nameif}", "host", i.ip), "iface:" + ref[1])
        if k == "grp":
            key = "grp:" + ref[1]
            if key in self.addr_names.map:
                return self.addr_names.map[key]
            members = [self.addr(mm) for mm in m.addr_groups[ref[1]].members]
            name = self.addr_names.get(key, ref[1])
            self.defined_addr.add(name)
            self.emit(f"address-group {q(name)} static {lst(members)}")
            if m.addr_groups[ref[1]].desc:
                self.emit(f"address-group {q(name)} description {q(m.addr_groups[ref[1]].desc)}")
            return name
        raise KeyError(ref)

    def addr_list(self, ref):
        if ref[0] == "ivs":
            ivs = list(ref[1])
            if ivs == [(0, 0xFFFFFFFF)]:
                return ["any"]
            return list(dict.fromkeys(self.addr_ivs(ivs, "tmo")))
        return [self.addr(ref)]

    def addr_ivs(self, ivs, tag):
        names = []
        for lo, hi in ivs:
            from .asa import AddrObj
            same = [n for n, o in self.m.addr_objs.items() if o.kind != "fqdn" and o.intervals() == [(lo, hi)]]
            if same:
                names.append(self.addr(("obj", same[0])))
                continue
            if lo == hi:
                o = AddrObj(f"H-{int2ip(lo)}", "host", int2ip(lo))
            else:
                cidrs = interval_to_cidrs(lo, hi)
                if len(cidrs) == 1:
                    net, plen = cidrs[0].split("/")
                    from .common import int2ip as _i
                    mask = _i((0xFFFFFFFF << (32 - int(plen))) & 0xFFFFFFFF)
                    o = AddrObj(f"N-{net}_{plen}", "subnet", net, mask)
                else:
                    o = AddrObj(f"R-{int2ip(lo)}-{int2ip(hi)}", "range", int2ip(lo), int2ip(hi))
            names.append(self.addr_obj(o, f"{tag}:{o.name}"))
        return names

    # ------------------------------------------------------------ services
    def svc_atom(self, a):
        """PAN service object name for a tcp/udp atom (with timeout override inside a timeout slice)."""
        proto = "tcp" if a.proto == 6 else "udp"
        dp = a.dports or [(1, 65535)]
        label = f"{proto}-{fmt_ranges(dp, '_')}"
        if a.sports:
            label += f"-src{fmt_ranges(a.sports, '_')}"
        tmo = getattr(self, "_tmo", None)
        ov = {}
        if tmo or self.app_timeout == "pin":
            # Service override pins the idle timer for this traffic. Without it PAN-OS applies the
            # App-ID's own (content-defined) timeout once the app is identified, which overrides the
            # global session timeout - so the ASA port-based timers would not be reproduced.
            # Unset override fields fall back to the override defaults (not the global values),
            # therefore TCP always carries both timeout and halfclose-timeout.
            who = f"class '{tmo['name']}'" if tmo else "timeout"
            def clamp(v, what):
                if v == 0 or v > 604800:
                    self.notes.append(f"{who} {what} {v}s -> 604800s (PAN-OS service override maximum)")
                    return 604800
                return max(1, v)
            m = self.m
            idle = (tmo or {}).get("idle", m.timeout("conn" if proto == "tcp" else "udp"))
            ov["timeout"] = clamp(idle, "idle")
            if proto == "tcp":
                ov["halfclose-timeout"] = clamp((tmo or {}).get("half_closed", m.timeout("half-closed")), "half-closed")
            label += "-t" + "_".join(str(v) for v in ov.values())
        name = self.svc_names.get("atom:" + label, label)
        if name not in self.defined_svc:
            self.defined_svc[name] = True
            s = f"service {q(name)} protocol {proto} port {fmt_ranges(dp)}"
            if a.sports:
                s += f" source-port {fmt_ranges(a.sports)}"
            self.emit(s)
            if ov:
                self.emit(f"service {q(name)} protocol {proto} override yes " +
                          " ".join(f"{k} {v}" for k, v in ov.items()))
        return name

    def app_atom(self, a):
        if a.proto == 1 and a.icmp_type is None:
            return "icmp"
        if a.proto == 1:
            label = f"c-icmp-{a.icmp_type}" + (f"-{a.icmp_code}" if a.icmp_code is not None else "")
            name = self.app_names.get(label)
            if name not in self.defined_app:
                self.defined_app.add(name)
                self.emit(f"application {name} category networking subcategory ip-protocol "
                          f"technology network-protocol risk 1")
                s = f"application {name} default ident-by-icmp-type type {a.icmp_type}"
                if a.icmp_code is not None:
                    s += f" code {a.icmp_code}"
                self.emit(s)
            return name
        name = self.app_names.get(f"c-ipproto-{a.proto}")
        if name not in self.defined_app:
            self.defined_app.add(name)
            self.emit(f"application {name} category networking subcategory ip-protocol "
                      f"technology network-protocol risk 1")
            self.emit(f"application {name} default ident-by-ip-protocol {a.proto}")
        return name

    def svc_ref(self, ref):
        """-> (pan service names, pan app names, is_any)"""
        m = self.m
        if ref[0] == "atom":
            a = ref[1]
            if a.proto == "ip":
                return [], [], True
            if a.proto in (6, 17):
                return [self.svc_atom(a)], [], False
            return [], [self.app_atom(a)], False
        key = f"{ref[0]}:{ref[1]}"
        if key in self.defined_svc:
            return self.defined_svc[key]
        if ref[0] == "obj":
            subs = [("atom", a) for a in m.svc_objs[ref[1]].atoms]
        else:
            g = m.svc_groups[ref[1]]
            subs = []
            for mm in g.members:
                if mm[0] == "ports":
                    from .asa import SvcAtom
                    protos = {"tcp": [6], "udp": [17], "tcp-udp": [6, 17]}[g.port_proto]
                    subs += [("atom", SvcAtom(p, None, list(mm[1]))) for p in protos]
                else:
                    subs.append(mm)
        svcs, apps, isany = [], [], False
        for s in subs:
            a, b, c = self.svc_ref(s)
            svcs += a
            apps += b
            isany = isany or c
        svcs = list(dict.fromkeys(svcs))
        apps = list(dict.fromkeys(apps))
        if svcs and not isany:
            if ref[0] == "obj" and len(svcs) == 1:
                pass  # single atom object: reuse atom service directly
            else:
                name = self.svc_names.get(key, ref[1])
                self.emit(f"service-group {q(name)} members {lst(svcs)}")
                svcs = [name]
        res = (svcs, apps, isany)
        self.defined_svc[key] = res
        return res

    def ace_services(self, ace):
        m = self.m
        if ace.proto[0] in ("svcobj", "svcgrp"):
            return self.svc_ref(("obj" if ace.proto[0] == "svcobj" else "grp", ace.proto[1]))
        svcs, apps, isany = [], [], False
        for a in m.ace_atoms(ace):
            x, y, z = self.svc_ref(("atom", a))
            svcs += x
            apps += y
            isany = isany or z
        return list(dict.fromkeys(svcs)), list(dict.fromkeys(apps)), isany

    # ------------------------------------------------------------ security policy
    def rule(self, name, frm, to, src, dst, apps, svcs, action, ace=None, desc=""):
        rn = self.rule_names.get(name)
        b = f"rulebase security rules {q(rn)}"
        self.emit(f"{b} from {lst(frm)} to {lst(to)} source {lst(src)} destination {lst(dst)} "
                  f"source-user any application {lst(apps)} service {lst(svcs)} action {action}")
        if desc:
            self.emit(f"{b} description {q(desc[:1023])}")
        if ace is not None and ace.inactive:
            self.emit(f"{b} disabled yes")
        return rn

    def gen_policy(self):
        m = self.m
        from .asa import AddrObj
        zones = m.named_ifaces()
        if len(zones) > 1:
            for i in zones:
                if not i.ip:
                    continue
                own = self.addr_obj(AddrObj(f"IF_{i.nameif}", "host", i.ip), "iface:" + i.nameif)
                others = [self.zone(z.nameif) for z in zones if z.nameif != i.nameif]
                self.rule(f"{i.nameif}-fw-if-protect", others, [self.zone(i.nameif)], ["any"], [own],
                          ["any"], ["any"], "deny", desc="ASA never permits traffic to a far interface address")
        for e in policy_layout(m):
            frm = [self.zone(e.from_zone)]
            to = [self.zone(z) for z in e.to_zones]
            if e.kind == "intrazone-deny":
                i = m.iface(e.from_zone)
                if i.ip:
                    own = self.addr_obj(AddrObj(f"IF_{i.nameif}", "host", i.ip), "iface:" + i.nameif)
                    rn = self.rule(e.name, frm, to, ["any"], [own], ["any"], ["any"], "deny",
                                   desc="ASA intra-interface deny (firewall's own address left to the mgmt profile)")
                    self.emit(f"rulebase security rules {q(rn)} negate-destination yes")
                    continue
            if e.kind in ("intrazone-deny", "final-deny"):
                self.rule(e.name, frm, to, ["any"], ["any"], ["any"], ["any"], "deny",
                          desc="ASA implicit behaviour")
                continue
            if e.kind == "seclevel":
                self.emit_timeout_slices(e, [(0, 0xFFFFFFFF)], [(0, 0xFFFFFFFF)], None)
                if self.app_timeout == "pin":
                    from .asa import SvcAtom
                    self.rule(e.name + "-pin", frm, to, ["any"], ["any"], ["any"],
                              [self.svc_atom(SvcAtom(6)), self.svc_atom(SvcAtom(17))], "allow",
                              desc="TCP/UDP part of the security-level permit with ASA idle timers pinned")
                self.rule(e.name, frm, to, ["any"], ["any"], ["any"], ["any"], "allow",
                          desc="ASA security-level implicit permit (high->low)")
                continue
            if e.ace.action == "permit" and e.kind in ("acl", "global"):
                self.emit_timeout_slices(e, m.ref_intervals(e.ace.src), m.ref_intervals(e.ace.dst), e.ace)
            self.emit_ace(e, frm, to)

    def emit_timeout_slices(self, e, src_ivs, dst_ivs, ace):
        """ASA per-class connection timeouts: emit the parts of this allow rule that fall into a
        timeout class as separate rules ABOVE it, using service objects with timeout override."""
        m = self.m
        from .asa import ACE, SvcAtom
        atoms = m.ace_atoms(ace) if ace is not None else [SvcAtom("ip")]
        to_zones = e.to_zones if e.kind != "global" else ["any"]
        for k, (f, ts, s2, d2, a2, cls) in enumerate(timeout_slices(m, e.from_zone, to_zones, src_ivs, dst_ivs, atoms), 1):
            if "idle" not in cls and "half_closed" not in cls:
                # connection-settings class without timers (dcd/embryonic only): on the ASA it still wins
                # over later classes (global policy) -> pin the global timers for this slice
                cls = {k: v for k, v in cls.items() if k not in ("embryonic", "dcd")}
            exp = []
            for a in a2:
                if a.proto == "ip":
                    exp += [SvcAtom(6), SvcAtom(17)]
                elif a.proto in (6, 17):
                    exp.append(a)
                else:
                    self.notes.append(f"class '{cls['name']}' timeout for non-TCP/UDP traffic cannot be set per rule "
                                      f"on PAN-OS (global timeout applies)")
            if not exp:
                continue
            sace = ACE(e.name, k, "permit", ("atoms", tuple(exp)), ("ivs", tuple(s2)), None, ("ivs", tuple(d2)), None)
            sace.raw = f"timeout class {cls['policy']}/{cls['name']} of: " + (ace.raw if ace else e.name)
            se = PolicyEntry("acl", f, ts, sace, f"{e.name}-tmo{k}")
            self._tmo = cls
            try:
                self.emit_ace(se, [self.zone(f)], [self.zone(t) for t in ts], restrict=ts)
            finally:
                self._tmo = None
            for extra in ("embryonic", "dcd"):
                if extra in cls:
                    self.notes.append(f"class '{cls['name']}': '{extra}' has no per-rule equivalent on PAN-OS "
                                      f"(global TCP handshake/init timers only)")

    def emit_ace(self, e, frm, to, restrict=None):
        m = self.m
        if True:
            ace = e.ace
            if self.dst_zone == "route" and e.kind in ("acl", "global"):
                zs = egress_zones(m, m.ref_intervals(ace.dst))
                allz = [i.nameif for i in m.named_ifaces()]
                if restrict is not None:
                    zs = (zs or set(allz)) & set(restrict)
                    to = [self.zone(z) for z in allz if z in zs] or to
                elif zs and set(zs) != set(allz):
                    to = [self.zone(z) for z in allz if z in zs]
            action = "allow" if ace.action == "permit" else "deny"
            src = self.addr_list(ace.src)
            dst = self.addr_list(ace.dst)
            svcs, apps, isany = self.ace_services(ace)
            desc = (ace.remark + " | " if ace.remark else "") + ace.raw
            atoms = m.ace_atoms(ace)
            # NAT-aware destinations (PAN matches pre-NAT destination address/port)
            extra_dst, extra_rules = [], []
            if e.kind in ("acl", "global"):
                ingress_list = [e.from_zone] if e.from_zone != "any" else [i.nameif for i in m.named_ifaces()]
                dst_ivs = m.ref_intervals(ace.dst)
                for ing in ingress_list:
                    for dm in dnat_maps(m, ing):
                        img = dm.image(dst_ivs)
                        if not img:
                            continue
                        same_only = dm.port is not None and dm.port[1] == dm.port[2] and atoms and all(
                            a.proto == dm.port[0] and a.dports == [(dm.port[1], dm.port[1])] and not a.sports
                            for a in atoms)
                        if dm.port is None or same_only:
                            extra_dst += self.addr_ivs(img, "nat")
                        else:
                            proto, rp, mp = dm.port
                            hit = isany or any(a.proto == proto and (a.dports is None or any(lo <= rp <= hi for lo, hi in a.dports)) for a in atoms)
                            if hit:
                                from .asa import SvcAtom
                                sname = self.svc_atom(SvcAtom(proto, None, [(mp, mp)]))
                                extra_rules.append((self.addr_ivs(img, "nat"), [sname], dm))
            if extra_dst:
                dst = dst + [d for d in extra_dst if d not in dst]
                if "any" in dst:
                    dst = ["any"]
            if isany:
                if self.app_timeout == "pin" and action == "allow":
                    from .asa import SvcAtom
                    pins = [self.svc_atom(SvcAtom(6)), self.svc_atom(SvcAtom(17))]
                    self.rule(e.name + "-pin", frm, to, src, dst, ["any"], pins, action, ace,
                              "TCP/UDP part with ASA idle timers pinned (service override) | " + desc)
                self.rule(e.name, frm, to, src, dst, ["any"], ["any"], action, ace, desc)
            else:
                if svcs:
                    self.rule(e.name, frm, to, src, dst, ["any"], svcs, action, ace, desc)
                if apps:
                    self.rule(e.name + "-app", frm, to, src, dst, apps, ["any"], action, ace, desc)
            for k, (d, s, dm) in enumerate(extra_rules, 1):
                self.rule(f"{e.name}-pat{k}", frm, to, src, d, ["any"], s, action, ace,
                          f"pre-NAT port for: {dm.rule.raw}")

    # ------------------------------------------------------------ NAT
    def nat_rule(self, name, frm, to, src, dst, svc="any", snat=None, dnat=None, disabled=False, desc=""):
        rn = self.rule_names.get("nat:" + name, name)
        b = f"rulebase nat rules {q(rn)}"
        self.emit(f"{b} from {lst(frm)} to {q(to)} source {lst(src)} destination {lst(dst)} service {q(svc)}")
        if snat:
            self.emit(f"{b} source-translation {snat}")
        if dnat:
            self.emit(f"{b} destination-translation {dnat}")
        if desc:
            self.emit(f"{b} description {q(desc[:1023])}")
        if disabled:
            self.emit(f"{b} disabled yes")

    def sport_snat(self, name, frm, to, src, proto, real_port, mapped, raw, dst=("any",)):
        """Outbound side of a static PAT: ASA translates connections whose SOURCE port is the real
        port. PAN-OS NAT rules match a service object, which can carry a source-port."""
        from .asa import SvcAtom
        if mapped is None:
            return
        svc = self.svc_atom(SvcAtom(proto, [(real_port, real_port)], None))
        self.nat_rule(name, frm, to, src, list(dst), svc, f"static-ip translated-address {q(mapped)}",
                      desc="source-port static NAT (outbound side) of: " + raw)

    def mapped_addr(self, ref, iface):
        if ref[0] == "interface":
            from .asa import AddrObj
            i = self.m.iface(iface)
            if not i.ip:
                return None
            return self.addr_obj(AddrObj(f"IF_{i.nameif}", "host", i.ip), "iface:" + i.nameif)
        return self.addr(ref)

    def dyn_snat(self, n):
        m = self.m
        fb = ""
        if n.pat_interface_fallback:
            fb = f" fallback interface-address interface {self.if_map[n.mapped_if]}"
        if n.mapped_src[0] == "interface":
            if n.mapped_if == "any":
                self.notes.append(f"NAT '{n.raw}': interface PAT with mapped 'any' cannot be converted")
                return None
            return f"dynamic-ip-and-port interface-address interface {self.if_map[n.mapped_if]}"
        ivs = m.ref_intervals(n.mapped_src)
        name = self.addr(n.mapped_src)
        if sum(b - a + 1 for a, b in ivs) == 1 or n.pat_pool:
            return f"dynamic-ip-and-port translated-address {q(name)}"
        if fb:
            return f"dynamic-ip translated-address {q(name)}{fb}"
        return f"dynamic-ip translated-address {q(name)}"

    def gen_nat(self):
        m = self.m
        for k, n in enumerate(m.nat_ordered(), 1):
            base = f"{n.obj_name or 'twice'}-{k}"
            frm = [self.zone(n.real_if)]
            to = self.zone(n.mapped_if)
            if n.kind == "object":
                src = [self.addr(n.real_src)]
                if n.ntype == "dynamic":
                    snat = self.dyn_snat(n)
                    if snat:
                        self.nat_rule(base, frm, to, src, ["any"], snat=snat, desc=n.raw)
                    continue
                wire_ivs = nat_ref_ivs(m, n.mapped_src, n.mapped_if)
                mapped = self.mapped_addr(n.mapped_src, n.mapped_if)
                if not wire_ivs or mapped is None:
                    self.notes.append(f"static NAT to a DHCP/PPPoE interface address not converted: {n.raw}")
                    continue
                to_in = route_lookup(m, wire_ivs[0][0]) or n.mapped_if
                if n.service is None:
                    self.nat_rule(base + "-out", frm, to, src, ["any"],
                                  snat=f"static-ip translated-address {q(mapped)}", desc=n.raw)
                    self.nat_rule(base + "-in", [self.zone(n.mapped_if)], self.zone(to_in),
                                  ["any"], [mapped], dnat=f"translated-address {q(src[0])}", desc=n.raw)
                else:
                    proto, rp, mp = n.service
                    from .asa import SvcAtom
                    self.sport_snat(base + "-out", frm, to, src, proto, rp, mapped, n.raw)
                    svc = self.svc_atom(SvcAtom(proto, None, [(mp, mp)]))
                    self.nat_rule(base + "-in", [self.zone(n.mapped_if)], self.zone(to_in), ["any"],
                                  [mapped], svc=svc,
                                  dnat=f"translated-address {q(src[0])} translated-port {rp}", desc=n.raw)
                continue
            # ---- twice NAT
            src = [self.addr(n.real_src)]
            dst = [self.addr(n.dst_mapped)] if n.dst_mapped else ["any"]
            identity_src = n.ntype == "static" and n.mapped_src == n.real_src
            identity_dst = not n.dst_mapped or n.dst_mapped == n.dst_real
            ts = twice_service(m, n)
            from .asa import SvcAtom
            if ts and ts["kind"] == "src":
                # static source-port translation: ASA only matches it for connections initiated
                # towards the mapped address/port -> PAN-OS destination NAT with port translation
                if m.ref_single_obj(n.mapped_src) is None and n.mapped_src[0] != "interface":
                    self.notes.append(f"static NAT to a multi-member group is not supported by PAN-OS: {n.raw}")
                    continue
                wire = nat_ref_ivs(m, n.mapped_src, n.mapped_if)
                if not wire:
                    self.notes.append(f"static NAT to a DHCP/PPPoE interface address not converted: {n.raw}")
                    continue
                to_in = route_lookup(m, wire[0][0]) or n.mapped_if
                rsrc = [self.addr(n.dst_real)] if n.dst_mapped else ["any"]
                rs = None if identity_dst else f"static-ip translated-address {q(self.addr(n.dst_mapped))}"
                svc = self.svc_atom(SvcAtom(ts["proto"], None, [(ts["mapped"], ts["mapped"])]))
                self.nat_rule(base + "-rev", [self.zone(n.mapped_if)], self.zone(to_in), rsrc,
                              [self.mapped_addr(n.mapped_src, n.mapped_if)], svc, rs,
                              f"translated-address {q(src[0])} translated-port {ts['real']}",
                              n.inactive, "static source-port NAT (inbound side) of: " + n.raw)
                if identity_dst:
                    self.sport_snat(base + "-out", frm, to, src, ts["proto"], ts["real"],
                                    self.mapped_addr(n.mapped_src, n.mapped_if), n.raw, dst)
                else:
                    self.notes.append(f"outbound side of source-port twice NAT with destination translation "
                                      f"not converted: {n.raw}")
                continue
            svc_fwd = "any"
            dnat_port = ""
            if ts:   # destination port translation
                svc_fwd = self.svc_atom(SvcAtom(ts["proto"], None, [(ts["mapped"], ts["mapped"])]))
                if ts["mapped"] != ts["real"]:
                    dnat_port = f" translated-port {ts['real']}"
            snat = None
            if n.ntype == "dynamic":
                snat = self.dyn_snat(n)
            elif not identity_src:
                if m.ref_single_obj(n.mapped_src) is None and n.mapped_src[0] != "interface":
                    self.notes.append(f"static NAT to a multi-member group is not supported by PAN-OS: {n.raw}")
                    continue
                snat = f"static-ip translated-address {q(self.mapped_addr(n.mapped_src, n.mapped_if))}"
            dnat = None
            if not identity_dst or dnat_port:
                dnat = f"translated-address {q(self.addr(n.dst_real))}{dnat_port}"
            if n.dst_mapped:
                # PAN-OS: NAT 'to' zone = zone of the ORIGINAL (pre-NAT) destination
                zs = {route_lookup(m, lo) for lo, hi in nat_ref_ivs(m, n.dst_mapped, n.mapped_if)}
                if len(zs) == 1 and None not in zs:
                    to = self.zone(zs.pop())
                elif not identity_dst:
                    self.notes.append(f"pre-NAT destination of '{n.raw}' spans several zones; NAT 'to' set to {to}")
            self.nat_rule(base, frm, to, src, dst, svc_fwd, snat, dnat, n.inactive, n.raw)
            # reverse direction (static, bidirectional) - only needed when something translates
            if n.ntype == "static" and not n.unidirectional and not identity_src and ts:
                self.notes.append(f"reverse direction of port-translating twice NAT not converted: {n.raw}")
            elif n.ntype == "static" and not n.unidirectional and not identity_src:
                wire = nat_ref_ivs(m, n.mapped_src, n.mapped_if)
                if not wire:
                    self.notes.append(f"static NAT to a DHCP/PPPoE interface address not converted: {n.raw}")
                    continue
                to_in = route_lookup(m, wire[0][0]) or n.mapped_if
                rsrc = [self.addr(n.dst_real)] if n.dst_mapped else ["any"]
                rs = None
                if not identity_dst:
                    rs = f"static-ip translated-address {q(self.addr(n.dst_mapped))}"
                self.nat_rule(base + "-rev", [self.zone(n.mapped_if)], self.zone(to_in), rsrc,
                              [self.mapped_addr(n.mapped_src, n.mapped_if)], "any", rs,
                              f"translated-address {q(src[0])}", n.inactive, "reverse of: " + n.raw)

    def gen_timeouts(self):
        """ASA global 'timeout' -> Device > Setup > Session > Session Timeouts."""
        t = self.m.timeouts
        mapping = [("conn", "timeout-tcp", 15999999, 3600), ("udp", "timeout-udp", 1599999, 30),
                   ("icmp", "timeout-icmp", 15999999, 6), ("half-closed", "timeout-tcp-half-closed", 604800, 120)]
        for k, key, mx, pan_default in mapping:
            v = self.m.timeout(k)
            if k in t or v != pan_default:    # ASA defaults differ from PAN-OS defaults (udp 120 vs 30 ...)
                if v == 0 or v > mx:
                    self.notes.append(f"timeout {k} {v}s -> {mx}s (PAN-OS maximum)")
                    v = mx
                self.emit(f"deviceconfig setting session {key} {v}")
                if k == "half-closed":
                    self.notes.append("timeout half-closed -> timeout-tcp-half-closed: the ASA timer starts once a "
                                      "FIN and its ACK are seen (FIN only: conn timer), PAN-OS starts it at the first FIN")
        if "sctp" in t:
            v = t["sctp"]
            if v == 0 or v > 604800:
                self.notes.append(f"timeout sctp {v}s -> 604800s (PAN-OS maximum)")
                v = 604800
            self.emit(f"deviceconfig setting session timeout-sctp {v}")
            self.notes.append("timeout sctp -> timeout-sctp (SCTP association idle time); check that the target "
                              "model accepts SCTP timers (SCTP Security may have to be enabled)")
        # ASA embryonic (SYN until the handshake completes, 30 s) = PAN-OS TCP init (SYN -> SYN-ACK)
        # + TCP handshake (SYN-ACK -> ACK), each 1-60 s
        e = self.m.timeout("embryonic")
        hs = min(60, max(1, e // 2))
        ini = min(60, max(1, e - hs))
        if (ini, hs) != (5, 10):
            self.emit(f"deviceconfig setting session timeout-tcp-init {ini}")
            self.emit(f"deviceconfig setting session timeout-tcp-handshake {hs}")
            self.notes.append(f"ASA embryonic timeout {e}s -> timeout-tcp-init {ini} + timeout-tcp-handshake {hs}"
                              + (" (PAN-OS maximum 60 + 60)" if ini + hs < e else ""))
        if self.m.sysopt_timewait:
            self.emit("deviceconfig setting session timeout-tcp-time-wait 15")
            self.notes.append("sysopt connection timewait (TIME_WAIT of at least 15 s) -> timeout-tcp-time-wait 15 "
                              "(the PAN-OS default is also 15)")
        if self.m.arp_timeout is not None:
            a = min(max(self.m.arp_timeout, 60), 65535)
            self.notes.append(f"arp timeout {self.m.arp_timeout}s: PAN-OS sets the ARP cache timeout with the "
                              f"operational command 'set system setting arp-cache-timeout {a}' (60-65535, not part "
                              "of the configuration) - apply manually")
        if self.app_timeout == "pin":
            self.notes.append("App-ID timeouts: PAN-OS applies each identified application's own timeout "
                              "(Objects > Applications) over the global session timeouts. To keep the ASA "
                              "port-based idle timers, TCP/UDP allow rules use service objects with "
                              "'override yes' (rules '-pin' cover service 'any'). Use --pan-app-timeout inherit "
                              "to let App-ID timeouts apply instead.")
        else:
            self.notes.append("App-ID timeouts (inherit mode): identified applications use their own timeouts; "
                              "the ASA idle timers are only applied as global defaults and per-class overrides, "
                              "so idle timers can differ from the ASA per application.")
        skipped = sorted(set(t) - {"conn", "udp", "icmp", "half-closed", "sctp"})
        if skipped:
            self.notes.append("ASA timeouts without a PAN-OS equivalent (app/ALG specific or NAT internal): "
                              + ", ".join(skipped))

    def gen_inspect(self):
        """ASA 'inspect' / 'no inspect' -> App-ID ALG. PAN-OS ALGs follow App-ID (any port) and only
        sccp, sip, teredo and unistim can be disabled (alg-override)."""
        from .fortios import NO_EQUIV, inspect_gap_note
        eff, notes = inspections(self.m)
        self.notes += notes
        for key, app in (("sip", "sip"), ("skinny", "sccp")):
            if ALG_MAP[key][0] not in eff:
                self.emit(f"shared alg-override application {app} alg-disabled yes")
                self.notes.append(f"no inspect {key}: {app} ALG disabled (shared alg-override)")
        off = [k for k, (eng, _, _) in ALG_MAP.items() if eng not in eff and k not in ("sip", "skinny")]
        if off:
            self.notes.append("ASA does not inspect " + ", ".join(off) + ": PAN-OS cannot disable these ALGs "
                              "(App-ID keeps opening pinholes) - use an application override policy if the "
                              "ASA behaviour must be kept")
        odd = [eng for k, (eng, _, _) in ALG_MAP.items() if eng in eff and
               set(eff[eng]) - set(__import__("netconv.plan", fromlist=["x"]).ASA_INSPECT_PORTS.get(eng, []))
               - ({__import__("netconv.plan", fromlist=["x"]).DNS_TCP} if eng == "dns" else set())]
        if odd:
            self.notes.append("inspection on non-standard ports (" + ", ".join(odd) + "): PAN-OS applies the ALG "
                              "wherever App-ID identifies the application - nothing to convert")
        for eng in sorted(eff):
            if eng in NO_EQUIV and NO_EQUIV[eng]:
                self.notes.append(inspect_gap_note(eng, "PAN-OS"))
        self.notes += inspect_map_notes(self.m)
        if "icmp" not in eff:
            self.notes.append("ASA does not inspect ICMP: echo replies need an ACL permit on the ASA, PAN-OS tracks "
                              "ICMP statefully (replies are allowed) - the target is more permissive here")

    def generate(self):
        for v in list(vars(self).values()):
            if isinstance(v, Namer):
                v.prefix = self._name_prefix
        self._tmo = None
        self.gen_inspect()
        self.gen_timeouts()
        self.gen_network()
        self.gen_policy()
        self.gen_nat()
        self.out = _pan_prune(self.out)
        return "\n".join(self.out) + "\n"


def _pan_tok(line):
    import shlex
    return [t for t in shlex.split(line) if t not in ("[", "]")]


def _pan_prune(lines):
    kinds = ("address", "address-group", "service", "service-group", "application")
    while True:
        defs, used = {}, set()
        for i, l in enumerate(lines):
            t = _pan_tok(l)[1:]
            if t[0] in kinds:
                defs.setdefault(t[1], []).append(i)
                if t[0] in ("address-group", "service-group") and t[2] in ("static", "members"):
                    used.update(t[3:])
            else:
                used.update(t)
        dead = {n for n in defs if n not in used}
        if not dead:
            return lines
        drop = {i for n in dead for i in defs[n]}
        lines = [l for i, l in enumerate(lines) if i not in drop]


def convert(m, if_map=None, dst_zone="route", app_timeout="pin", name_prefix="", taken=(),
            if_mode="physical", trunk=None, used_vlans=None):
    from .ifplan import apply_if_mode
    m, if_map, if_notes = apply_if_mode(m, if_mode, if_map, trunk, used_vlans)
    g = PanGen(m, if_map, dst_zone, app_timeout, name_prefix, taken)
    g.notes[:0] = if_notes
    text = g.generate()
    return text, g.notes, g.if_map
