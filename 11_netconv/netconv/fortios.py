"""ASA model -> FortiOS CLI script (central NAT mode, one zone per ASA nameif).

Central NAT is used deliberately: like ASA 8.3+, firewall policies then match the *real*
(post-DNAT) addresses, SNAT lives in central-snat-map and DNAT lives in VIPs.
"""
from .common import Namer, int2ip, mask2len, fmt_ranges, interval_to_cidrs, ivs_size
from .plan import (inspect_map_notes, policy_layout, nat_ref_ivs, twice_service, egress_zones, timeout_slices, PolicyEntry,
                   inspections, ALG_MAP, FORTI_DEFAULT_HELPERS, global_port_classes, timeout_classes,
                   FORTI_HELPER_FIRST_ID, inspect_timer_classes, INSPECT_PM)

FORTI_SVC_RESERVED = """ALL ALL_TCP ALL_UDP ALL_ICMP ALL_ICMP6 GRE AH ESP AOL BGP DHCP DNS FINGER FTP
FTP_GET FTP_PUT GOPHER H323 HTTP HTTPS IKE IMAP IMAPS Internet-Locator-Service IRC L2TP LDAP
NetMeeting NFS NNTP NTP OSPF PC-Anywhere PING TIMESTAMP INFO_REQUEST INFO_ADDRESS ONC-RPC
DCE-RPC POP3 POP3S PPTP QUAKE RAUDIO REXEC RIP RLOGIN RSH SCCP SIP SIP-MSNmessenger SAMBA SMTP
SMTPS SNMP SSH SYSLOG TALK TELNET TFTP MGCP UUCP VDOLIVE WAIS WINFRAME X-WINDOWS PING6 MS-SQL
MYSQL RDP VNC DHCP6 SQUID SOCKS WINS KERBEROS LDAP_UDP SMB NONE webproxy TRACEROUTE""".split()


def q(s):
    return '"' + str(s).replace('"', "'") + '"'


def ql(items):
    return " ".join(q(i) for i in dict.fromkeys(items))


NO_EQUIV = {"esmtp": "ESMTP command/banner inspection", "xdmcp": "XDMCP", "netbios": "NetBIOS NAT rewrite",
            "ip-options": "IP options filtering", "snmp": "SNMP version filtering", "ctiqbe": "CTIQBE",
            "ils": "ILS/LDAP", "http": "HTTP inspection", "gtp": "GTP", "radius-accounting": "RADIUS accounting",
            "icmp-error": "ICMP error NAT", "dns": None,
            "diameter": "Diameter", "sctp": "SCTP PPID inspection", "m3ua": "M3UA", "stun": "STUN/WebRTC pinholes",
            "vxlan": "VXLAN", "mmp": "MMP (Cisco Unified Presence)", "lisp": "LISP",
            "ipsec-pass-thru": "IPsec pass-through", "ipv6": "IPv6 header inspection", "waas": "WAAS",
            "im": "instant messaging", "scansafe": "Cloud Web Security"}
# engines whose closest target feature needs a licence or a separate profile: (FortiOS, PAN-OS)
INSPECT_ALT = {
    "gtp": ("FortiOS Carrier licence (gtp-c udp/2123, gtp-u udp/2152 session helpers + GTP profile)",
            "GTP Security + Mobile Network Protection profile"),
    "sctp": ("config sctp-filter profile (PPID filters) on the firewall policy",
             "SCTP Security + SCTP Protection profile"),
    "diameter": ("FortiOS 7.4.2+ config diameter-filter profile (IPS licence)",
                 "SCTP Protection profile Diameter filtering"),
    "m3ua": ("sctp-filter profile PPID filter only", "SCTP Protection profile SS7 / PPID filtering"),
    "ipv6": (None, "Zone Protection IPv6 packet-based protection (closest)"),
}


def inspect_gap_note(eng, target):
    """Report line for an ASA inspection engine that the target does not convert."""
    alt = INSPECT_ALT.get(eng, (None, None))[0 if target == "FortiOS" else 1]
    if alt:
        return f"inspect {eng}: not converted - closest {target} feature: {alt} (configure manually)"
    return f"inspect {eng}: no {target} equivalent ({NO_EQUIV[eng]}) - not converted"


FORTI_NO_EQUIV_TIMEOUT = {
    "xlate": "FortiOS keeps NAT with the session, there is no separate translation-slot timer",
    "pat-xlate": "no equivalent for overload IP pools (only port-block-allocation pools have pba-timeout)",
    "h323": "H.245/H.323 media are expectation/dynamic sessions; they use the default session timers",
    "mgcp": "MGCP media are dynamic sessions; they use the default session timers",
    "mgcp-pat": "no equivalent (NAT lives with the session)",
    "sip_media": "RTP/RTCP sessions use the default UDP timer (voip profile call-keepalive is a different feature)",
    "sip-provisional-media": "no equivalent",
    "sip-disconnect": "no equivalent",
    "sip-callinit-timeout": "no equivalent",
    "sunrpc": "SunRPC slots are expectation/dynamic sessions; they use the default session timers",
    "icmp-error": "no equivalent",
    "conn-holddown": "no equivalent (route-change behaviour differs)",
    "floating-conn": "no equivalent (route-change behaviour differs)",
    "igp-stale-route": "routing protocol timer, not converted",
    "tcp-proxy-reassembly": "no equivalent",
    "gsn": "GTP (FortiOS Carrier) not converted",
}


class FortiGen:
    def __init__(self, m, if_map=None, dst_zone="route", name_prefix="", taken=()):
        self.taken = set(taken)
        self._name_prefix = name_prefix
        self.m = m
        self.dst_zone = dst_zone
        self.notes = []
        self.addr_names = Namer(79, r"[^A-Za-z0-9_.\- ]", reserved=("all", "none"))
        self.svc_names = Namer(79, r"[^A-Za-z0-9_.\- ]", reserved=FORTI_SVC_RESERVED)
        self.pool_names = Namer(79)
        self.pol_names = Namer(35, r"[^A-Za-z0-9_.\- ]")
        self.if_map = self._build_if_map(if_map or {})
        self.zone_names = Namer(35, reserved=list(self.if_map.values()) + ["any"])
        self.sec = {k: [] for k in ("interface", "zone", "route", "address", "addrgrp", "svc",
                                    "svcgrp", "ippool", "vip", "policy", "snat")}
        self.done = {}

    # ------------------------------------------------------------ helpers
    def _build_if_map(self, user):
        """ASA hw -> FortiGate interface: physical -> portN, Port-channelN -> aggN (802.3ad),
        RedundantN -> redN (FortiOS 'redundant' type), sub-interface -> <parent>-v<vlan>."""
        m = self.m
        self.hw_map, k = dict(user), 1
        def phys(hw):
            nonlocal k
            if hw not in self.hw_map:
                while f"port{k}" in self.hw_map.values() or f"port{k}" in self.taken:
                    k += 1
                self.hw_map[hw] = f"port{k}"
                k += 1
            return self.hw_map[hw]
        self.aggregates = {}
        for i in m.interfaces:
            parent = i.hw.partition(".")[0]
            if parent in self.hw_map or not (i.nameif or i.members or i.channel_group):
                continue
            if parent.startswith(("Port-channel", "Redundant")):
                kind = "agg" if parent.startswith("Port-channel") else "red"
                n = int(parent.lstrip("Port-channelRedundant") or 1)
                while f"{kind}{n}" in self.taken or f"{kind}{n}" in self.hw_map.values():
                    n += 1
                self.hw_map[parent] = f"{kind}{n}"
            elif i.channel_group is None:
                phys(parent)
        for i in m.interfaces:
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
            res[i.nameif] = (f"{base}-v{vlan}"[:15]) if sub else base
            if parent.lower().startswith("vlan"):
                self.notes.append(f"ASA SVI '{i.hw}' ({i.nameif}) mapped to {base}; check physical cabling")
        return res

    def zone(self, nameif):
        return "any" if nameif == "any" else self.zone_names.get(nameif)

    def edit(self, sec, name, sets):
        body = [f"    edit {name if isinstance(name, int) else q(name)}"]
        body += [f"        set {s}" for s in sets]
        body.append("    next")
        self.sec[sec].append("\n".join(body))

    # ------------------------------------------------------------ network
    def agg_sets(self, hw):
        agg = self.aggregates[hw]
        if hw.startswith("Port-channel"):
            mode = {"active": "active", "passive": "passive"}.get(agg.lacp_mode, "static")
            return ["type aggregate", f"member {ql(self.hw_map[x] for x in agg.members)}", f"lacp-mode {mode}"]
        return ["type redundant", f"member {ql(self.hw_map[x] for x in agg.members)}"]

    def gen_network(self):
        m = self.m
        named_parents = {self.if_map[i.nameif] for i in m.named_ifaces()}
        for hw in self.aggregates:          # aggregates first (VLANs may sit on top of them)
            if self.hw_map[hw] not in named_parents:
                self.edit("interface", self.hw_map[hw], ['vdom "root"'] + self.agg_sets(hw))
        for i in m.named_ifaces():
            port = self.if_map[i.nameif]
            sets = ['vdom "root"']
            if i.hw in self.aggregates:
                sets += self.agg_sets(i.hw)
            parent, _, sub = port.partition("-v")
            if sub:
                sets += [f"interface {q(parent)}", f"vlanid {sub}"]
            if i.addr_mode == "dhcp":
                sets += ["mode dhcp", f"defaultgw {'enable' if i.setroute else 'disable'}"]
            elif i.addr_mode == "pppoe":
                g = m.vpdn.get(i.pppoe_group or "", {})
                sets += ["mode pppoe"]
                if g.get("localname"):
                    sets.append(f"username {q(g['localname'])}")
                sets.append(f"defaultgw {'enable' if i.setroute else 'disable'}")
                self.notes.append(f"PPPoE password for {port} is not converted - set it on the FortiGate")
            elif i.ip:
                sets += ["mode static", f"ip {i.ip} {i.mask}"]
            if i.mtu:
                sets += ["mtu-override enable", f"mtu {i.mtu}"]
            sets += ["allowaccess ping", f"alias {q(i.nameif[:25])}"]
            if i.desc:
                sets.append(f"description {q(i.desc[:255])}")
            if i.shutdown:
                sets.append("status down")
            self.edit("interface", port, sets)
            self.edit("zone", self.zone(i.nameif), [f"interface {q(port)}"])
        for n, r in enumerate(m.routes, 1):
            if r.dynamic:
                continue
            port = self.if_map.get(r.nameif)
            if not port:
                self.notes.append(f"route via unknown interface '{r.nameif}' skipped")
                continue
            self.edit("route", n, [f"dst {r.net} {r.mask}", f"gateway {r.gw}", f"device {q(port)}",
                                   f"distance {max(1, r.metric)}"])

    # ------------------------------------------------------------ addresses
    def addr_obj(self, o, key):
        name = self.addr_names.get(key, o.name)
        if key in self.done:
            return name
        self.done[key] = True
        if o.kind == "host":
            sets = [f"subnet {o.v1} 255.255.255.255"]
        elif o.kind == "subnet":
            sets = [f"subnet {o.v1} {o.v2}"]
        elif o.kind == "range":
            sets = ["type iprange", f"start-ip {o.v1}", f"end-ip {o.v2}"]
        else:
            sets = ["type fqdn", f"fqdn {q(o.v1)}"]
        if o.desc:
            sets.append(f"comment {q(o.desc[:255])}")
        self.edit("address", name, sets)
        return name

    def addr(self, ref):
        from .asa import AddrObj
        m = self.m
        k = ref[0]
        if k == "any":
            return "all"
        if k == "inline":
            o = ref[1]
            return self.addr_obj(AddrObj(o.name.replace("_", "-", 1), o.kind, o.v1, o.v2), "inline:" + o.name)
        if k == "obj":
            return self.addr_obj(m.addr_objs[ref[1]], "obj:" + ref[1])
        if k == "iface":
            i = m.iface(ref[1])
            return self.addr_obj(AddrObj(f"IF_{i.nameif}", "host", i.ip), "iface:" + ref[1])
        if k == "grp":
            key = "grp:" + ref[1]
            if key in self.done:
                return self.addr_names.map[key]
            members = [self.addr(mm) for mm in m.addr_groups[ref[1]].members]  # members first
            name = self.addr_names.get(key, ref[1])
            self.done[key] = True
            sets = [f"member {ql(members)}"]
            if m.addr_groups[ref[1]].desc:
                sets.append(f"comment {q(m.addr_groups[ref[1]].desc[:255])}")
            self.edit("addrgrp", name, sets)
            return name
        raise KeyError(ref)

    def mapped_ref_name(self, ref, iface):
        from .asa import AddrObj
        if ref[0] == "interface":
            i = self.m.iface(iface)
            return self.addr_obj(AddrObj(f"IF_{i.nameif}", "host", i.ip), "iface:" + i.nameif)
        return self.addr(ref)

    # ------------------------------------------------------------ services
    def svc_atom(self, a):
        if a.proto == "ip":
            return "ALL"
        if a.proto == 1 and a.icmp_type is None:
            return "ALL_ICMP"
        if a.proto in (6, 17):
            p = "tcp" if a.proto == 6 else "udp"
            dp = a.dports or [(1, 65535)]
            label = f"{p}-{fmt_ranges(dp, '_')}" + (f"-src{fmt_ranges(a.sports, '_')}" if a.sports else "")
            timers = (getattr(self, "_svc_timers", None) or {}) if p == "tcp" else {}
            if timers:
                label += "".join(f"-{ {'tcp-halfclose-timer': 'hc', 'tcp-halfopen-timer': 'ho'}[k]}{v}" for k, v in timers.items())
            key = "atom:" + label
            name = self.svc_names.get(key, label)
            if key not in self.done:
                self.done[key] = True
                ranges = []
                for lo, hi in dp:
                    d = f"{lo}" if lo == hi else f"{lo}-{hi}"
                    if a.sports:
                        for slo, shi in a.sports:
                            ranges.append(f"{d}:{slo}" if slo == shi else f"{d}:{slo}-{shi}")
                    else:
                        ranges.append(d)
                self.edit("svc", name, [f"{p}-portrange {' '.join(ranges)}"] +
                          [f"{k} {v}" for k, v in timers.items()])
            return name
        if a.proto == 1:
            label = f"icmp-{a.icmp_type}" + (f"-{a.icmp_code}" if a.icmp_code is not None else "")
            key = "atom:" + label
            name = self.svc_names.get(key, label)
            if key not in self.done:
                self.done[key] = True
                sets = ["protocol ICMP", f"icmptype {a.icmp_type}"]
                if a.icmp_code is not None:
                    sets.append(f"icmpcode {a.icmp_code}")
                self.edit("svc", name, sets)
            return name
        label = f"ipproto-{a.proto}"
        key = "atom:" + label
        name = self.svc_names.get(key, label)
        if key not in self.done:
            self.done[key] = True
            self.edit("svc", name, ["protocol IP", f"protocol-number {a.proto}"])
        return name

    def svc_ref(self, ref):
        m = self.m
        if ref[0] == "atom":
            return self.svc_atom(ref[1])
        key = f"svc{ref[0]}:{ref[1]}"
        if key in self.done:
            return self.done[key]
        if ref[0] == "obj":
            subs = [("atom", a) for a in m.svc_objs[ref[1]].atoms]
        else:
            from .asa import SvcAtom
            g = m.svc_groups[ref[1]]
            subs = []
            for mm in g.members:
                if mm[0] == "ports":
                    protos = {"tcp": [6], "udp": [17], "tcp-udp": [6, 17]}[g.port_proto]
                    subs += [("atom", SvcAtom(p, None, list(mm[1]))) for p in protos]
                else:
                    subs.append(mm)
        members = list(dict.fromkeys(self.svc_ref(s) for s in subs))
        if "ALL" in members:
            res = "ALL"
        elif ref[0] == "obj" and len(members) == 1:
            res = members[0]
        else:
            res = self.svc_names.get(key, ref[1])
            self.edit("svcgrp", res, [f"member {ql(members)}"])
        self.done[key] = res
        return res

    def ace_services(self, ace):
        if ace.proto[0] in ("svcobj", "svcgrp"):
            return [self.svc_ref(("obj" if ace.proto[0] == "svcobj" else "grp", ace.proto[1]))]
        svcs = [self.svc_atom(a) for a in self.m.ace_atoms(ace)]
        return ["ALL"] if "ALL" in svcs else list(dict.fromkeys(svcs))

    # ------------------------------------------------------------ policy
    def gen_policy(self):
        self.pid = 0
        m = self.m
        for e in policy_layout(m):
            if e.kind == "final-deny":
                continue   # FortiOS implicit deny
            if e.kind == "seclevel":
                self.emit_timeout_slices(e, [(0, 0xFFFFFFFF)], [(0, 0xFFFFFFFF)], None)
            elif e.ace is not None and e.ace.action == "permit" and e.kind in ("acl", "global"):
                self.emit_timeout_slices(e, m.ref_intervals(e.ace.src), m.ref_intervals(e.ace.dst), e.ace)
            self.emit_policy(e)

    def emit_timeout_slices(self, e, src_ivs, dst_ivs, ace):
        """ASA per-class connection timeouts -> policies ABOVE the original one, restricted to the
        class slice: policy 'session-ttl' (TCP and UDP). Global port-only classes are per-port entries."""
        m = self.m
        from .asa import ACE, SvcAtom
        atoms = m.ace_atoms(ace) if ace is not None else [SvcAtom("ip")]
        to_zones = e.to_zones if e.kind != "global" else ["any"]
        for k, (f, ts, s2, d2, a2, cls) in enumerate(timeout_slices(m, e.from_zone, to_zones, src_ivs, dst_ivs, atoms), 1):
            if cls["policy"] in (m.service_policies.get("global"), INSPECT_PM) and cls["name"] in self.port_classes:
                continue        # expressed as a per-port entry in 'config system session-ttl'
            # per-class TCP state timers -> custom service timers (1-86400 s; ASA 0 = never -> 86400)
            st = {}
            for ak, fk in (("half_closed", "tcp-halfclose-timer"), ("embryonic", "tcp-halfopen-timer")):
                if ak in cls:
                    v = cls[ak]
                    if v == 0 or v > 86400:
                        self.notes.append(f"class '{cls['name']}' {ak} {v}s -> 86400s (FortiOS service {fk} maximum)")
                        v = 86400
                    st[fk] = max(v, 1)
            if st:
                cls = dict(cls, _svc_timers=st)
            if "idle" not in cls:
                # connection-settings class without idle: on the ASA it wins over later classes and the
                # global timeout applies -> own policy (blocks later class policies); the global value is
                # pinned only where a per-port entry would otherwise apply
                cls = dict(cls, idle={6: m.timeout("conn"), 17: m.timeout("udp")}, pinned=True)
            tcp = [a for a in a2 if a.proto == 6] + ([SvcAtom(6)] if any(a.proto == "ip" for a in a2) else [])
            udp = [a for a in a2 if a.proto == 17] + ([SvcAtom(17)] if any(a.proto == "ip" for a in a2) else [])
            if any(a.proto not in (6, 17, "ip") for a in a2):
                self.notes.append(f"class '{cls['name']}' timeout for non-TCP/UDP traffic not converted "
                                  f"(global session-ttl applies)")
            for part, atoms_p in (("tcp", tcp), ("udp", udp)):
                if not atoms_p:
                    continue
                sace = ACE(e.name, k, "permit", ("atoms", tuple(atoms_p)), ("ivs", tuple(s2)), None,
                           ("ivs", tuple(d2)), None)
                sace.raw = f"timeout class {cls['policy']}/{cls['name']} of: " + (ace.raw if ace else e.name)
                se = PolicyEntry("acl", f, ts, sace, f"{e.name}-tmo{k}{part[0]}")
                ttl = cls["idle"][6 if part == "tcp" else 17] if isinstance(cls["idle"], dict) else cls["idle"]
                if cls.get("pinned"):
                    pr = 6 if part == "tcp" else 17
                    hit = any(pp == pr and any(lo <= h and l <= hi for l, h in (a.dports or [(0, 65535)]))
                              for pp, lo, hi, _ in self.port_entries for a in atoms_p)
                    if not hit:
                        self._svc_timers = cls.get("_svc_timers") if part == "tcp" else None
                        try:
                            self.emit_policy(se, restrict=ts)      # global timer applies as is
                        finally:
                            self._svc_timers = None
                        continue
                    if ttl < 300:
                        self.notes.append(f"class '{cls['name']}': global {part.upper()} timeout {ttl}s cannot be "
                                          f"pinned on a policy (minimum 300s) where a per-port entry overlaps")
                # policy session-ttl: 300-2764800, 'never' (ASA 0); applies to TCP and UDP sessions
                if ttl == 0:
                    ttl = "never"
                elif ttl > 2764800:
                    self.notes.append(f"class '{cls['name']}' idle {ttl}s -> 2764800s (FortiOS policy session-ttl max)")
                    ttl = 2764800
                elif ttl < 300:
                    self.notes.append(f"class '{cls['name']}' {part.upper()} idle {ttl}s -> 300s (FortiOS policy "
                                      f"session-ttl minimum; only per-port entries go below 300s)")
                    ttl = 300
                self._svc_timers = cls.get("_svc_timers") if part == "tcp" else None
                try:
                    self.emit_policy(se, restrict=ts, session_ttl=ttl)
                finally:
                    self._svc_timers = None
            if "dcd" in cls and k == 1:
                self.notes.append(f"class '{cls['name']}': dcd (dead connection detection) has no FortiOS equivalent")

    def emit_policy(self, e, restrict=None, session_ttl=None):
        self.pid += 1
        m = self.m
        to_zones = e.to_zones
        if self.dst_zone == "route" and e.kind in ("acl", "global"):
            zs = egress_zones(m, m.ref_intervals(e.ace.dst))
            allz = [i.nameif for i in m.named_ifaces()]
            if restrict is not None:
                zs = (zs or set(allz)) & set(restrict)
                to_zones = [z for z in allz if z in zs] or to_zones
            elif zs and set(zs) != set(allz):
                to_zones = [z for z in allz if z in zs]
        sets = [f"name {q(self.pol_names.get(e.name))}",
                f"srcintf {q(self.zone(e.from_zone))}",
                f"dstintf {ql(self.zone(z) for z in to_zones)}"]
        if e.ace is None:
            sets += ['srcaddr "all"', 'dstaddr "all"',
                     f"action {'deny' if e.kind == 'intrazone-deny' else 'accept'}",
                     'schedule "always"', 'service "ALL"',
                     f"comments {q('ASA implicit behaviour: ' + e.kind)}"]
        else:
            ace = e.ace
            sets += [f"srcaddr {ql(self.addr_list(ace.src))}", f"dstaddr {ql(self.addr_list(ace.dst))}",
                     f"action {'accept' if ace.action == 'permit' else 'deny'}",
                     'schedule "always"', f"service {ql(self.ace_services(ace))}",
                     "logtraffic all" if ace.log or ace.action == "permit" else "logtraffic disable"]
            if session_ttl:
                sets.append(f"session-ttl {session_ttl}")
            if ace.inactive:
                sets.append("status disable")
            c = (ace.remark + " | " if ace.remark else "") + ace.raw
            sets.append(f"comments {q(c[:1023])}")
        self.edit("policy", self.pid, sets)

    def addr_list(self, ref):
        from .asa import AddrObj
        if ref[0] != "ivs":
            return [self.addr(ref)]
        ivs = list(ref[1])
        if ivs == [(0, 0xFFFFFFFF)]:
            return ["all"]
        names = []
        for lo, hi in ivs:
            if lo == hi:
                o = AddrObj(f"H-{int2ip(lo)}", "host", int2ip(lo))
            else:
                cidrs = interval_to_cidrs(lo, hi)
                if len(cidrs) == 1:
                    net, plen = cidrs[0].split("/")
                    mask = int2ip((0xFFFFFFFF << (32 - int(plen))) & 0xFFFFFFFF)
                    o = AddrObj(f"N-{net}_{plen}", "subnet", net, mask)
                else:
                    o = AddrObj(f"R-{int2ip(lo)}-{int2ip(hi)}", "range", int2ip(lo), int2ip(hi))
            names.append(self.addr_obj(o, "ivs:" + o.name))
        return list(dict.fromkeys(names))

    # ------------------------------------------------------------ NAT
    def pool(self, ivs, kind, label):
        key = f"pool:{kind}:{ivs}"
        name = self.pool_names.get(key, label)
        if key not in self.done:
            self.done[key] = True
            self.edit("ippool", name, [f"type {kind}", f"startip {int2ip(ivs[0][0])}",
                                       f"endip {int2ip(ivs[-1][1])}"])
            if len(ivs) > 1:
                self.notes.append(f"ippool {name}: non-contiguous mapped addresses collapsed to one range")
        return name

    def vip(self, label, extintf, wire, real, port=None, src_filter=None):
        name = self.addr_names.get("vip:" + label, label)
        ext = int2ip(wire[0]) if wire[0] == wire[1] else f"{int2ip(wire[0])}-{int2ip(wire[1])}"
        mp = int2ip(real[0]) if real[0] == real[1] else f"{int2ip(real[0])}-{int2ip(real[1])}"
        sets = [f"extip {ext}", f"mappedip {q(mp)}", f"extintf {q(extintf)}"]
        if port:
            proto, rp, xp = port
            sets += ["portforward enable", f"protocol {'tcp' if proto == 6 else 'udp'}",
                     f"extport {xp}", f"mappedport {rp}"]
        if src_filter:
            cidrs = [c for lo, hi in src_filter for c in interval_to_cidrs(lo, hi)]
            sets.append(f"src-filter {ql(cidrs)}")
        self.edit("vip", name, sets)

    def snat(self, srcintf, dstintf, orig, dst, nat, pool=None, comment="", disabled=False, sport=None):
        sid = len(self.sec["snat"]) + 1
        sets = [f"srcintf {q(srcintf)}", f"dstintf {q(dstintf)}", f"orig-addr {q(orig)}",
                f"dst-addr {q(dst)}", f"nat {'enable' if nat else 'disable'}"]
        if sport:   # (proto, real_port, mapped_port): match original source port, keep/translate it
            sets += [f"protocol {sport[0]}", f"orig-port {sport[1]}", f"nat-port {sport[2]}"]
        if pool:
            sets.append(f"nat-ippool {q(pool)}")
        if disabled:
            sets.append("status disable")
        if comment:
            sets.append(f"comments {q(comment[:1023])}")
        self.edit("snat", sid, sets)

    def dyn_pool(self, n, label):
        """None => egress interface address. Returns (ok, poolname)."""
        m = self.m
        if n.mapped_src[0] == "interface":
            return True, None
        ivs = m.ref_intervals(n.mapped_src)
        if ivs_size(ivs) == 1 or n.pat_pool:
            return True, self.pool(ivs, "overload", label)
        if n.pat_interface_fallback:
            self.notes.append(f"'{n.raw}': dynamic NAT with interface PAT fallback -> overload pool "
                              f"(fallback to interface not reproduced)")
            return True, self.pool(ivs, "overload", label)
        return True, self.pool(ivs, "one-to-one", label)

    def gen_nat(self):
        m = self.m
        for k, n in enumerate(m.nat_ordered(), 1):
            label = f"{n.obj_name or 'twice'}-{k}"
            si, di = self.zone(n.real_if), self.zone(n.mapped_if)
            ext_port = "any" if n.mapped_if == "any" else self.if_map[n.mapped_if]
            if n.kind == "object":
                orig = self.addr(n.real_src)
                if n.ntype == "dynamic":
                    ok, pool = self.dyn_pool(n, f"pool-{label}")
                    self.snat(si, di, orig, "all", True, pool, n.raw)
                    continue
                wire = nat_ref_ivs(m, n.mapped_src, n.mapped_if)
                real = m.ref_intervals(n.real_src)
                if not wire:
                    self.notes.append(f"static NAT to a DHCP/PPPoE interface address not converted: {n.raw}")
                    continue
                if len(wire) != 1 or len(real) != 1:
                    self.notes.append(f"static NAT with non-contiguous objects not converted: {n.raw}")
                    continue
                self.vip(f"vip-{label}", ext_port, wire[0], real[0], n.service)
                if n.service is not None and len(wire) == 1 and ivs_size(wire) == 1:
                    # outbound side of static PAT: connections from the real SOURCE port
                    self.snat(si, di, orig, "all", True, self.pool(wire, "overload", f"pool-{label}"),
                              n.raw + "  (source-port side)", sport=n.service)
                if n.service is None:
                    # Central NAT SNAT priority (Fortinet KB 209514): nat-source-vip > central-SNAT ippool
                    # > reverse SNAT by the static VIP > egress interface. A central-SNAT entry WITHOUT an
                    # ippool therefore yields the VIP's exact 1:1 reverse mapping on the VIP's extintf.
                    self.snat(si, di, orig, "all", True, None, n.raw + "  (reverse SNAT via VIP)")
                continue
            # ---- twice NAT
            identity_src = n.ntype == "static" and n.mapped_src == n.real_src
            identity_dst = not n.dst_mapped or n.dst_mapped == n.dst_real
            orig = self.addr(n.real_src)
            dst_post = self.addr(n.dst_real) if n.dst_real else "all"
            ts = twice_service(m, n)
            if ts and ts["kind"] == "src":
                # static source-port NAT: inbound side only -> port-forward VIP on the mapped side
                wire = nat_ref_ivs(m, n.mapped_src, n.mapped_if)
                real = m.ref_intervals(n.real_src)
                if len(wire) != 1 or len(real) != 1:
                    self.notes.append(f"twice static NAT with non-contiguous objects not converted: {n.raw}")
                    continue
                self.vip(f"vip-{label}-rev", ext_port, wire[0], real[0],
                         (ts["proto"], ts["real"], ts["mapped"]),
                         m.ref_intervals(n.dst_real) if n.dst_real else None)
                if not identity_dst:
                    dm = m.ref_intervals(n.dst_mapped)
                    self.snat(di, si, self.addr(n.dst_real), orig, True,
                              self.pool(dm, "overload" if ivs_size(dm) == 1 else "one-to-one",
                                        f"pool-{label}-rev"), "reverse of: " + n.raw, n.inactive)
                    self.notes.append(f"outbound side of source-port twice NAT with destination translation "
                                      f"not converted: {n.raw}")
                elif ivs_size(wire) == 1:
                    self.snat(si, di, orig, dst_post, True, self.pool(wire, "overload", f"pool-{label}"),
                              n.raw + "  (source-port side)", n.inactive,
                              sport=(ts["proto"], ts["real"], ts["mapped"]))
                continue
            port = None
            if ts and ts["mapped"] != ts["real"]:
                port = (ts["proto"], ts["real"], ts["mapped"])
            # forward destination translation -> VIP on the real-side interface
            if not identity_dst or port:
                w = nat_ref_ivs(m, n.dst_mapped, n.mapped_if)
                r = m.ref_intervals(n.dst_real)
                in_port = "any" if n.real_if == "any" else self.if_map[n.real_if]
                if len(w) == 1 and len(r) == 1:
                    self.vip(f"vip-{label}-fwd", in_port, w[0], r[0], port, m.ref_intervals(n.real_src)
                             if n.real_src[0] != "any" else None)
                else:
                    self.notes.append(f"twice NAT destination with non-contiguous objects not converted: {n.raw}")
            if n.ntype == "dynamic":
                ok, pool = self.dyn_pool(n, f"pool-{label}")
                self.snat(si, di, orig, dst_post, True, pool, n.raw, n.inactive)
            elif identity_src:
                self.snat(si, di, orig, dst_post, False, None, n.raw, n.inactive)
            else:
                wire = nat_ref_ivs(m, n.mapped_src, n.mapped_if)
                real = m.ref_intervals(n.real_src)
                if len(wire) != 1 or len(real) != 1:
                    self.notes.append(f"twice static NAT with non-contiguous objects not converted: {n.raw}")
                    continue
                kind = "overload" if ivs_size(wire) == 1 else "one-to-one"
                self.snat(si, di, orig, dst_post, True, self.pool(wire, kind, f"pool-{label}"), n.raw, n.inactive)
                if kind == "one-to-one":
                    self.notes.append(f"'{n.raw}': twice static subnet NAT -> one-to-one ippool "
                                      f"(address pairing is dynamic, not fixed offset)")
                if ts and not n.unidirectional:
                    self.notes.append(f"reverse direction of port-translating twice NAT not converted: {n.raw}")
                elif not n.unidirectional:
                    self.vip(f"vip-{label}-rev", ext_port, wire[0], real[0], None,
                             m.ref_intervals(n.dst_real) if n.dst_real else None)
                    if not identity_dst:
                        dm = m.ref_intervals(n.dst_mapped)
                        self.snat(di, si, self.addr(n.dst_real), orig, True,
                                  self.pool(dm, "overload" if ivs_size(dm) == 1 else "one-to-one",
                                            f"pool-{label}-rev"), "reverse of: " + n.raw, n.inactive)

    def gen_timeouts(self):
        """ASA global 'timeout' -> config system session-ttl / config system global."""
        t, m = self.m.timeouts, self.m
        self.glob, self.sttl = [], []
        # emitted when set on the ASA or when the ASA default differs from the FortiOS default
        u = m.timeout("udp")
        if "udp" in t or u != 180:
            self.glob.append(f"udp-idle-timer {min(max(u, 1), 86400) if u else 86400}")
            if u == 0 or u > 86400:
                self.notes.append(f"timeout udp {u}s -> udp-idle-timer 86400 (FortiOS maximum, no 'never')")
        # ASA keeps embryonic (SYN-only) connections 30 s by default ('set connection timeout embryonic');
        # FortiOS tcp-halfopen-timer default is 10 s
        e = m.timeout("embryonic")
        if e != 10:
            self.glob.append(f"tcp-halfopen-timer {min(max(e, 1), 86400)}")
        h = m.timeout("half-closed")
        if "half-closed" in t or h != 120:
            self.glob.append(f"tcp-halfclose-timer {min(max(h, 1), 86400) if h else 86400}")
            self.notes.append("timeout half-closed -> tcp-halfclose-timer: the ASA timer starts once a FIN and its "
                              "ACK are seen (FIN only: conn timer), FortiOS starts it at the first FIN")
        if m.sysopt_timewait:
            self.glob.append("tcp-timewait-timer 15")
            self.notes.append("sysopt connection timewait (TIME_WAIT of at least 15 s) -> tcp-timewait-timer 15")
        v = m.timeout("conn")
        if "conn" in t or v != 3600:
            if v == 0:
                self.notes.append("timeout conn 0 (no idle timeout) -> session-ttl default never")
                self.sttl.append("    set default never")
            else:
                if v > 2764800:
                    self.notes.append(f"timeout conn {v}s -> 2764800s (FortiOS maximum)")
                    v = 2764800
                elif v < 300:
                    self.notes.append(f"timeout conn {v}s -> 300s (FortiOS minimum)")
                self.sttl.append(f"    set default {max(v, 300)}")
        if m.arp_timeout is not None:
            self.notes.append(f"arp timeout {m.arp_timeout}s not converted - FortiOS has no configurable ARP cache "
                              "lifetime (the interface 'reachable-time' is the closest setting)")
        entries = []                     # (protocol, start, end, timeout)
        i = m.timeout("icmp")
        if "icmp" in t or i != 60:
            entries.append((1, None, None, max(i, 1) if i else "never"))
        # global-policy classes that only match ports -> per-port TTL entries (TCP/UDP, 1-2764800 | never)
        self.port_classes = global_port_classes(m)
        self.port_entries = []
        gpm = m.service_policies.get("global")
        for cls in (timeout_classes(m, gpm) if gpm else []) + inspect_timer_classes(m):
            if cls["name"] not in self.port_classes or "idle" not in cls:
                continue
            v = cls["idle"]
            if v == 0:
                v = "never"
            elif v > 2764800:
                self.notes.append(f"class '{cls['name']}' idle {v}s -> 2764800s (FortiOS maximum)")
                v = 2764800
            for proto, lo, hi in self.port_classes[cls["name"]]:
                if any(p == proto and l <= hi and lo <= h for p, l, h, _ in self.port_entries):
                    self.notes.append(f"class '{cls['name']}' {proto}/{lo}-{hi} overlaps an earlier class - "
                                      f"check the order of the session-ttl port entries")
                self.port_entries.append((proto, lo, hi, v))
                entries.append((proto, lo, hi, v))
            if cls.get("inspect_timer"):
                self.notes.append(f"timeout {cls['inspect_timer']} {cls['idle']}s (inspected control connection "
                                  f"{', '.join(f'{p}/{lo}' + (f'-{hi}' if hi != lo else '') for p, lo, hi in self.port_classes[cls['name']])})"
                                  f" -> session-ttl port entry")
            else:
                self.notes.append(f"class '{cls['name']}' (global policy, port match) -> session-ttl port entry")
        sc = m.timeout("sctp")       # ASA 2 min; FortiOS SCTP follows session-ttl default (3600)
        entries.append((132, 0, 65535, sc if sc else "never"))
        if entries:
            self.sttl += ["    config port"]
            for n, (proto, lo, hi, v) in enumerate(entries, 1):
                self.sttl += [f"        edit {n}", f"            set protocol {proto}"]
                if lo is not None:
                    self.sttl += [f"            set start-port {lo}", f"            set end-port {hi}"]
                self.sttl += [f"            set timeout {v}", "        next"]
            self.sttl += ["    end"]
        self.notes.append("Application control: an application list entry with 'session-ttl' takes precedence "
                          "over service, policy and system session-ttl. The converted policies carry no "
                          "application list, so the ASA timers apply; re-check timers if app control is added.")
        for k in sorted(set(t) - {"conn", "udp", "icmp", "half-closed", "sctp", "sip", "h225", "uauth",
                                  "sip-invite"}):
            self.notes.append(f"timeout {k} {t[k]}s not converted - {FORTI_NO_EQUIV_TIMEOUT.get(k, 'no FortiOS equivalent')}")
        if "sip-invite" in t and "sip" not in inspections(m)[0]:
            self.notes.append(f"timeout sip-invite {t['sip-invite']}s not converted - SIP is not inspected")
        if "uauth" in t and not m.uauth_used:
            self.notes.append(f"timeout uauth {t['uauth']}s not converted - no 'aaa authentication match/include' "
                              f"(cut-through proxy) in the input")

    def gen_inspect(self):
        """ASA 'inspect' / 'no inspect' -> session helpers, SIP/SCCP ALG (VoIP)."""
        eff, notes = inspections(self.m)
        self.notes += notes
        want = []
        for key, (eng, helper, _) in ALG_MAP.items():
            if helper is None or eng not in eff:
                continue
            for proto, lo, hi in eff[eng]:
                h = "dns-tcp" if helper == "dns-udp" and proto == 6 else helper
                if hi - lo > 31:
                    self.notes.append(f"inspect {eng} on {lo}-{hi}: port range too wide for session helpers, skipped")
                    continue
                for port in range(lo, hi + 1):
                    if (h, proto, port) not in want:
                        want.append((h, proto, port))
        # the FortiGate factory helpers stay as they are; only what the ASA inspects beyond them is added
        self.helpers = [h for h in want if h not in FORTI_DEFAULT_HELPERS]
        if self.helpers:
            self.notes.append("session helpers added for ASA inspection beyond the FortiGate defaults: " +
                              ", ".join(f"{n} {'tcp' if p == 6 else 'udp'}/{po}" for n, p, po in self.helpers) +
                              f" (ids {FORTI_HELPER_FIRST_ID}..{FORTI_HELPER_FIRST_ID + len(self.helpers) - 1}; "
                              "change the ids if they are already used on the target)")
        kept = sorted({(n, p, po) for n, p, po in FORTI_DEFAULT_HELPERS} - set(want))
        if kept:
            self.notes.append("FortiGate default session helpers kept although the ASA does not inspect them: " +
                              ", ".join(f"{n} {'tcp' if p == 6 else 'udp'}/{po}" for n, p, po in kept) +
                              " - delete them with 'config system session-helper / delete <id>' if the ASA "
                              "behaviour must be kept")
        sip, sccp = "sip" in eff, "skinny" in eff
        self.voip_mode = None
        self.voip_prof = []
        if not sip and not sccp:
            self.voip_mode = "kernel-helper-based"
            self.notes.append("no inspect sip / skinny: SIP/SCCP proxy ALG off (default-voip-alg-mode "
                              "kernel-helper-based). The default SIP session helper (udp/5060) is kept; delete it "
                              "too to switch SIP handling off completely")
        elif not sip:
            self.voip_prof = [("sip", "disable")]
            self.notes.append("no inspect sip: SIP disabled in VoIP profile 'default' (SCCP ALG kept). The default "
                              "SIP session helper (udp/5060) is kept; delete it too to switch SIP handling off completely")
        elif not sccp:
            self.voip_prof = [("sccp", "disable")]
            self.notes.append("no inspect skinny: SCCP disabled in VoIP profile 'default'")
        si = self.m.timeouts.get("sip-invite")
        if sip and si is not None:
            if self.voip_mode == "kernel-helper-based":
                self.notes.append("timeout sip-invite not converted - SIP ALG not in proxy mode")
            else:
                v = min(max(si, 10), 3600)
                if v != si:
                    self.notes.append(f"timeout sip-invite {si}s -> {v}s (provisional-invite-expiry-time range 10-3600)")
                self.voip_prof.append(("sip", f"provisional-invite-expiry-time {v}"))
                self.notes.append(f"timeout sip-invite {si}s -> voip profile 'default' sip provisional-invite-expiry-time "
                                  f"{v} (closest FortiOS timer: how long the SIP ALG waits on a provisional INVITE)")
        if sip and set(eff["sip"]) - {(6, 5060, 5060), (17, 5060, 5060)}:
            self.notes.append("inspect sip on non-standard ports: SIP ALG listens on 5060 - set sip-tcp-port/"
                              "sip-udp-port in 'config system settings' manually")
        for eng in sorted(eff):
            if eng in NO_EQUIV and NO_EQUIV[eng]:
                self.notes.append(inspect_gap_note(eng, "FortiOS"))
        self.notes += inspect_map_notes(self.m)
        if "icmp" not in eff:
            self.notes.append("ASA does not inspect ICMP: echo replies need an ACL permit on the ASA, FortiOS tracks "
                              "ICMP statefully (replies are allowed) - the target is more permissive here")

    def gen_uauth(self):
        m = self.m
        self.user_setting = []
        if not m.uauth_used:
            return
        mode = "inactivity" if "inactivity" in m.uauth else "absolute"
        sec = m.uauth.get(mode, m.timeout("uauth"))
        mins = min(max(-(-sec // 60), 1), 1440)
        self.user_setting = [f"auth-timeout-type {'idle-timeout' if mode == 'inactivity' else 'hard-timeout'}",
                             f"auth-timeout {mins}"]
        self.notes.append(f"timeout uauth {sec}s {mode} -> config user setting auth-timeout {mins} (minutes), "
                          f"{'idle' if mode == 'inactivity' else 'hard'} timeout"
                          + ("; ASA had both absolute and inactivity - FortiOS has one type, inactivity used"
                             if len(m.uauth) > 1 else ""))

    def generate(self):
        self.gen_uauth()
        for v in list(vars(self).values()):
            if isinstance(v, Namer):
                v.prefix = self._name_prefix
        self._udp_idle = None
        self.gen_inspect()
        self.gen_timeouts()
        self.gen_network()
        self.gen_policy()
        self.gen_nat()
        out = ["config system settings", "    set central-nat enable"]
        if self.voip_mode:
            out.append(f"    set default-voip-alg-mode {self.voip_mode}")
        out.append("end")
        if self.helpers:
            out.append("config system session-helper")
            for i, (h, proto, port) in enumerate(self.helpers, FORTI_HELPER_FIRST_ID):
                out += [f"    edit {i}", f"        set name {h}", f"        set protocol {proto}",
                        f"        set port {port}", "    next"]
            out.append("end")
        if self.voip_prof:
            out += ["config voip profile", '    edit "default"']
            secs = {}
            for sec, kv in self.voip_prof:
                secs.setdefault(sec, []).append(kv if " " in kv else f"status {kv}")
            for sec, kvs in secs.items():
                out += [f"        config {sec}"] + [f"            set {kv}" for kv in kvs] + ["        end"]
            out += ["    next", "end"]
        if self.glob:
            out += ["config system global"] + [f"    set {g}" for g in self.glob] + ["end"]
        if self.user_setting:
            out += ["config user setting"] + [f"    set {g}" for g in self.user_setting] + ["end"]
        if self.sttl:
            out += ["config system session-ttl"] + self.sttl + ["end"]
        titles = [("interface", "config system interface"), ("zone", "config system zone"),
                  ("route", "config router static"), ("address", "config firewall address"),
                  ("addrgrp", "config firewall addrgrp"), ("svc", "config firewall service custom"),
                  ("svcgrp", "config firewall service group"), ("ippool", "config firewall ippool"),
                  ("vip", "config firewall vip"), ("policy", "config firewall policy"),
                  ("snat", "config firewall central-snat-map")]
        for key, title in titles:
            if self.sec[key]:
                out.append(title)
                out += self.sec[key]
                out.append("end")
        return "\n".join(out) + "\n"


def convert(m, if_map=None, dst_zone="route", name_prefix="", taken=(),
            if_mode="physical", trunk=None, used_vlans=None):
    from .ifplan import apply_if_mode
    m, if_map, if_notes = apply_if_mode(m, if_mode, if_map, trunk, used_vlans)
    g = FortiGen(m, if_map, dst_zone, name_prefix, taken)
    g.notes[:0] = if_notes
    text = g.generate()
    return text, g.notes, g.if_map
