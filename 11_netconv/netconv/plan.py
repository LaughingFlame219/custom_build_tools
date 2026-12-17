"""Vendor-neutral conversion planning shared by all target generators.

* policy_layout(): turns ASA access-groups + security-levels into an ordered list of
  zone-based policy entries that reproduce ASA first-match semantics.
* dnat_maps(): every destination translation that a packet entering an interface can hit
  (used by PAN-OS, whose security policy matches the *pre-NAT* destination).
* route_lookup(): connected + static route longest-prefix match on the ASA model.
"""
from dataclasses import dataclass
from .common import ip2int, net_interval, in_intervals, port_num


def route_lookup(m, ipn):
    best = None
    for i in m.named_ifaces():
        if i.ip:
            lo, hi = net_interval(i.ip, i.mask)
            if lo <= ipn <= hi:
                plen = 32 - (hi - lo + 1).bit_length() + 1
                if not best or plen > best[0] or (plen == best[0] and best[2] > 0):
                    best = (plen, i.nameif, 0)
    for r in m.routes:
        lo, hi = net_interval(r.net, r.mask)
        if lo <= ipn <= hi:
            plen = 32 - (hi - lo + 1).bit_length() + 1
            if not best or plen > best[0] or (plen == best[0] and r.metric < best[2]):
                best = (plen, r.nameif, r.metric)
    return best[1] if best else None


def route_prefix_ivs(m):
    out = []
    for i in m.named_ifaces():
        if i.ip:
            out.append(net_interval(i.ip, i.mask))
    for r in m.routes:
        out.append(net_interval(r.net, r.mask))
    return out


def egress_zones(m, ivs):
    """Set of nameifs that traffic towards the address intervals can leave through (longest-prefix
    routing over connected + static routes). Exact: the address space is cut at every prefix boundary
    and each elementary segment is looked up once. Returns None when unknown (e.g. FQDN)."""
    if not ivs:
        return None
    pref = route_prefix_ivs(m)
    zones = set()
    for lo, hi in ivs:
        cuts = {lo}
        for a, b in pref:
            if lo < a <= hi:
                cuts.add(a)
            if lo <= b < hi:
                cuts.add(b + 1)
        for c in cuts:
            z = route_lookup(m, c)
            if z:
                zones.add(z)
    return zones


@dataclass
class PolicyEntry:
    kind: str            # intrazone-deny | acl | global | seclevel | final-deny
    from_zone: str       # nameif or 'any'
    to_zones: list       # ['any'] or nameifs
    ace: object = None
    name: str = ""


def policy_layout(m):
    zones = [i.nameif for i in m.named_ifaces()]
    in_acl = {ag.nameif: ag.acl for ag in m.access_groups if ag.direction == "in" and ag.acl in m.acls}
    out_acl = {ag.nameif: ag.acl for ag in m.access_groups if ag.direction == "out" and ag.acl in m.acls}
    glob = [ag.acl for ag in m.access_groups if ag.direction == "global" and ag.acl in m.acls]
    entries = []
    if not m.same_sec_intra:
        for z in zones:
            entries.append(PolicyEntry("intrazone-deny", z, [z], name=f"{z}-intrazone-deny"))
    for z in zones:
        if z in in_acl:
            for ace in m.acls[in_acl[z]]:
                entries.append(PolicyEntry("acl", z, ["any"], ace, f"{ace.acl}-{ace.idx}"))
    for z, acl in out_acl.items():
        for ace in m.acls[acl]:
            entries.append(PolicyEntry("acl-out", "any", [z], ace, f"{ace.acl}-{ace.idx}"))
    for acl in glob:
        for ace in m.acls[acl]:
            entries.append(PolicyEntry("global", "any", ["any"], ace, f"{ace.acl}-{ace.idx}"))
    if not glob:
        lvl = {i.nameif: i.seclevel for i in m.named_ifaces()}
        for z in zones:
            if z in in_acl:
                continue
            targets = [t for t in zones if t != z and (lvl[t] < lvl[z] or (lvl[t] == lvl[z] and m.same_sec_inter))]
            if m.same_sec_intra:
                targets.append(z)
            if targets:
                entries.append(PolicyEntry("seclevel", z, targets, name=f"{z}-seclevel-permit"))
    for z in zones:
        entries.append(PolicyEntry("final-deny", z, ["any"], name=f"{z}-implicit-deny"))
    return entries


# ---------------------------------------------------------------- NAT helpers
def nat_ref_ivs(m, ref, iface_name):
    if ref[0] == "interface":
        i = m.iface(iface_name)
        if i is None or not i.ip:      # DHCP/PPPoE interface: address unknown offline
            return []
        n = ip2int(i.ip)
        return [(n, n)]
    return m.ref_intervals(ref)


def contiguous(ivs):
    if len(ivs) != 1:
        return None
    return ivs[0]


def svc_obj_port(m, name):
    """Single (proto, port) of a tcp/udp service object used in twice NAT."""
    o = m.svc_objs[name]
    a = o.atoms[0]
    rng = a.dports or a.sports
    return a.proto, rng[0][0]


def twice_service(m, n):
    """Interpret 'service A B' of a twice NAT rule (Cisco ASA CLI guide, Twice NAT):
    the service objects decide the direction -
      destination port translation: objects hold destination ports, order = mapped real
      source port translation (static only): objects hold source ports, order = real mapped
    Returns dict(kind='dst'|'src', proto, real, mapped) or None."""
    if not n.service or n.kind != "twice":
        return None
    a, b = m.svc_objs[n.service[0]].atoms[0], m.svc_objs[n.service[1]].atoms[0]
    if a.dports and b.dports:
        return {"kind": "dst", "proto": a.proto, "mapped": a.dports[0][0], "real": b.dports[0][0]}
    if a.sports and b.sports:
        return {"kind": "src", "proto": a.proto, "real": a.sports[0][0], "mapped": b.sports[0][0]}
    return None


@dataclass
class DnatMap:
    rule: object
    wire: tuple          # (lo,hi)
    real: tuple          # (lo,hi)
    port: tuple = None   # (proto, real_port, mapped_port)
    src_ivs: list = None
    egress: str = None   # interface the translated packet goes to (None = route lookup)

    def image(self, ivs):
        """Wire-side image of the real-side intervals ivs."""
        out = []
        rlo, rhi = self.real
        wlo, whi = self.wire
        for a, b in ivs:
            lo, hi = max(a, rlo), min(b, rhi)
            if lo <= hi:
                if (rhi - rlo) == (whi - wlo):
                    out.append((lo - rlo + wlo, hi - rlo + wlo))
                elif wlo == whi:   # many->one (should only be PAT); map to the one address
                    out.append((wlo, wlo))
        return out


def dnat_maps(m, ingress):
    res = []
    for n in m.nat_ordered():
        if n.inactive or n.ntype != "static":
            continue
        if n.kind == "object":
            if n.mapped_if not in (ingress, "any"):
                continue
            wire = contiguous(nat_ref_ivs(m, n.mapped_src, n.mapped_if))
            real = contiguous(m.ref_intervals(n.real_src))
            if not wire or not real:
                continue
            port = n.service
            res.append(DnatMap(n, wire, real, port, None,
                               None if n.real_if == "any" or n.route_lookup else n.real_if))
        else:
            # reverse direction of a twice rule (connection initiated from mapped side)
            if n.mapped_if in (ingress, "any") and not n.unidirectional:
                wire = contiguous(nat_ref_ivs(m, n.mapped_src, n.mapped_if))
                real = contiguous(m.ref_intervals(n.real_src))
                port = None
                ts = twice_service(m, n)
                if ts and ts["kind"] == "src":
                    port = (ts["proto"], ts["real"], ts["mapped"])
                if wire and real and (wire != real or port):
                    res.append(DnatMap(n, wire, real, port,
                                       m.ref_intervals(n.dst_real) if n.dst_real else None,
                                       None if n.real_if == "any" or n.route_lookup else n.real_if))
            # forward direction with destination translation
            if n.dst_mapped and n.real_if in (ingress, "any"):
                wire = contiguous(nat_ref_ivs(m, n.dst_mapped, n.mapped_if))
                real = contiguous(m.ref_intervals(n.dst_real))
                port = None
                ts = twice_service(m, n)
                if ts and ts["kind"] == "dst" and ts["mapped"] != ts["real"]:
                    port = (ts["proto"], ts["real"], ts["mapped"])
                if wire and real and (wire != real or port):
                    res.append(DnatMap(n, wire, real, port, m.ref_intervals(n.real_src),
                                       None if n.mapped_if == "any" or n.route_lookup else n.mapped_if))
    return res


# ---------------------------------------------------------------- session timeouts (MPF)
def _atom_match(a, p):
    from .common import in_ranges
    if a.proto == "ip":
        return True
    if a.proto != p["proto"]:
        return False
    if a.proto in (6, 17):
        return (a.dports is None or in_ranges(p["dport"], a.dports)) and \
               (a.sports is None or in_ranges(p.get("sport", 0), a.sports))
    if a.proto == 1:
        return a.icmp_type is None or a.icmp_type == p.get("itype")
    return True


INSPECT_PM = "__inspect__"        # pseudo policy-map: protocol timers of inspected control connections
# ASA: with inspection on, the control connection uses the protocol timer instead of conn/udp
INSPECT_TIMERS = {"sip": "sip", "h323-h225": "h225"}


def inspect_timer_classes(m):
    from .asa import SvcAtom
    eff = inspections(m)[0]
    out = []
    for eng, key in INSPECT_TIMERS.items():
        if eng not in eff or not eff[eng]:
            continue
        atoms = [SvcAtom(p, None, [(lo, hi)]) for p, lo, hi in eff[eng]]
        out.append(dict(name=f"inspect-{eng}", policy=INSPECT_PM, idle=m.timeout(key), inspect_timer=key,
                        specs=[(True, [(0, 0xFFFFFFFF)], [(0, 0xFFFFFFFF)], atoms)]))
    return out


def timeout_classes(m, pm_name):
    """Classes of a policy-map that carry connection-timeout actions, in order.
    Each: {name, idle, half_closed, embryonic, dcd, specs=[(permit?, src_ivs, dst_ivs, atoms)]}"""
    from .asa import SvcAtom
    if pm_name == INSPECT_PM:
        return inspect_timer_classes(m)
    out = []
    for cname, st in m.policy_maps.get(pm_name, []):
        if not any(k in st for k in ("idle", "half_closed", "embryonic", "dcd")):
            continue
        mt = m.class_maps.get(cname)
        specs = None
        if mt is None:
            pass
        elif mt[0] == "acl" and mt[1] in m.acls:
            specs = [(a.action == "permit", m.ref_intervals(a.src), m.ref_intervals(a.dst), m.ace_atoms(a))
                     for a in m.acls[mt[1]] if not a.inactive]
        elif mt[0] == "port":
            specs = [(True, [(0, 0xFFFFFFFF)], [(0, 0xFFFFFFFF)], [SvcAtom(p, None, list(mt[2])) for p in mt[1]])]
        elif mt[0] == "any":
            specs = [(True, [(0, 0xFFFFFFFF)], [(0, 0xFFFFFFFF)], [SvcAtom("ip")])]
        out.append(dict(name=cname, policy=pm_name, specs=specs, **st))
    return out


def global_port_classes(m):
    """Classes of the GLOBAL service-policy whose match is address independent (match port / match any /
    ACL lines with any-any) -> {class name: [(proto, lo, hi)]}, in class order. These can be expressed
    as device-wide per-port timers (FortiOS 'config system session-ttl / config port')."""
    pm = m.service_policies.get("global")
    out = {}
    full = [(0, 0xFFFFFFFF)]
    for cls in (timeout_classes(m, pm) if pm else []) + inspect_timer_classes(m):
        if not cls["specs"]:
            continue
        ports = []
        ok = True
        for permit, sivs, divs, atoms in cls["specs"]:
            if not permit or sivs != full or divs != full:
                ok = False
                break
            for a in atoms:
                if a.proto in (6, 17) and not a.sports:
                    ports += [(a.proto, lo, hi) for lo, hi in (a.dports or [(0, 65535)])]
                elif a.proto == "ip":
                    ports += [(6, 0, 65535), (17, 0, 65535)]
                else:
                    ok = False
        if ok and ports:
            out[cls["name"]] = ports
    return out


def class_matches(cls, src, dst, p):
    if not cls["specs"]:
        return False
    for permit, sivs, divs, atoms in cls["specs"]:
        if in_intervals(src, sivs) and in_intervals(dst, divs) and any(_atom_match(a, p) for a in atoms):
            return permit
    return False


def policy_chain(m, ingress, egress):
    """Policy-maps consulted for a flow: ingress interface, egress interface (connection settings are
    bidirectional), then the global policy - first matching class wins."""
    chain = []
    for k in (ingress, egress, "global"):
        pm = m.service_policies.get(k)
        if pm and pm not in chain:
            chain.append(pm)
    if inspect_timer_classes(m):
        chain.append(INSPECT_PM)       # lowest precedence: MPF classes first
    return chain


def flow_timeout_class(m, ingress, egress, src, dst, p):
    for pm in policy_chain(m, ingress, egress):
        for cls in timeout_classes(m, pm):
            if class_matches(cls, src, dst, p):
                return cls
    return None


def ivs_intersect(a, b):
    out = []
    for x1, x2 in a:
        for y1, y2 in b:
            lo, hi = max(x1, y1), min(x2, y2)
            if lo <= hi:
                out.append((lo, hi))
    return out


def _rng_intersect(a, b):
    if a is None:
        return b
    if b is None:
        return a
    r = ivs_intersect(a, b)
    return r or False


def atoms_intersect(xs, ys):
    from .asa import SvcAtom
    out = []
    for x0 in xs:
        for y0 in ys:
            x, y = (y0, x0) if x0.proto == "ip" else (x0, y0)    # never rebind the loop variable
            if y.proto == "ip":
                out.append(x)
                continue
            if x.proto != y.proto:
                continue
            if x.proto in (6, 17):
                sp, dp = _rng_intersect(x.sports, y.sports), _rng_intersect(x.dports, y.dports)
                if sp is False or dp is False:
                    continue
                out.append(SvcAtom(x.proto, sp, dp))
            elif x.proto == 1:
                if x.icmp_type is not None and y.icmp_type is not None and x.icmp_type != y.icmp_type:
                    continue
                out.append(SvcAtom(1, icmp_type=x.icmp_type if x.icmp_type is not None else y.icmp_type))
            else:
                out.append(x)
    seen, res = set(), []
    for a in out:
        if a.key() not in seen:
            seen.add(a.key())
            res.append(a)
    return res


def timeout_slices(m, from_zone, to_zones, src_ivs, dst_ivs, atoms):
    """For an allow rule (from_zone -> to_zones, src/dst/atoms) return the slices that must carry a
    class timeout, in ASA precedence order: [(to_zones_subset, src_ivs, dst_ivs, atoms, cls)].
    Rules are emitted in this order above the original rule (same action), so first-match on the
    target reproduces ASA's 'first matching class' semantics. Class ACL deny lines are honoured by
    emitting an exclusion is not possible on the targets - such classes are reported."""
    zones = [i.nameif for i in m.named_ifaces()]
    froms = zones if from_zone == "any" else [from_zone]
    tos = zones if to_zones == ["any"] else list(to_zones)
    groups = {}
    for f in froms:
        for t in tos:
            chain = tuple(policy_chain(m, f, t))
            if chain:
                groups.setdefault((f, chain), []).append(t)
    out = []
    for (f, chain), ts in groups.items():
        for pm in chain:
            for cls in timeout_classes(m, pm):
                if not cls["specs"]:
                    continue
                for permit, sivs, divs, catoms in cls["specs"]:
                    if not permit:
                        continue
                    s2, d2 = ivs_intersect(src_ivs, sivs), ivs_intersect(dst_ivs, divs)
                    a2 = atoms_intersect(atoms, catoms)
                    if s2 and d2 and a2:
                        out.append((f, ts, s2, d2, a2, cls))
    return out


# ===================================================================== application inspection (ALG)
# ASA 'match default-inspection-traffic' ports per engine (Cisco ASA config guide, inspection table)
ASA_INSPECT_PORTS = {
    "ctiqbe": [(6, 2748, 2748)], "dcerpc": [(6, 135, 135)], "dns": [(17, 53, 53)], "ftp": [(6, 21, 21)],
    "gtp": [(17, 2123, 2123), (17, 3386, 3386)], "h323-h225": [(6, 1720, 1720)],
    "h323-ras": [(17, 1718, 1719)], "http": [(6, 80, 80)], "ils": [(6, 389, 389)],
    "mgcp": [(17, 2427, 2427), (17, 2727, 2727)], "netbios": [(17, 137, 138)],
    "radius-accounting": [(17, 1646, 1646)], "rsh": [(6, 514, 514)], "rtsp": [(6, 554, 554)],
    "sip": [(6, 5060, 5060), (17, 5060, 5060)], "skinny": [(6, 2000, 2000)], "esmtp": [(6, 25, 25)],
    "sqlnet": [(6, 1521, 1521)], "sunrpc": [(6, 111, 111), (17, 111, 111)], "tftp": [(17, 69, 69)],
    "xdmcp": [(17, 177, 177)], "snmp": [(17, 161, 162)], "pptp": [(6, 1723, 1723)],
    # ASA 9.22 'Default Inspections and NAT Limitations' (engines off by default)
    "diameter": [(6, 3868, 3868), (6, 5868, 5868), (132, 3868, 3868)], "m3ua": [(132, 2905, 2905)],
    "stun": [(6, 3478, 3478), (17, 3478, 3478)], "vxlan": [(17, 4789, 4789)], "mmp": [(6, 5443, 5443)],
}
# DNS over TCP (TCP/53) is inspected only when the DNS inspection policy map has 'tcp-inspection'
DNS_TCP = (6, 53, 53)
# factory 'policy-map global_policy / class inspection_default' (ASA 9.x running-config default)
ASA_FACTORY_INSPECT = ["dns", "ftp", "h323-h225", "h323-ras", "ip-options", "netbios", "rsh", "rtsp",
                       "skinny", "esmtp", "sqlnet", "sunrpc", "tftp", "sip", "xdmcp"]
# ALGs that exist on all three platforms: key -> (ASA engine, FortiOS session-helper, PAN-OS App-ID)
ALG_MAP = {
    "ftp": ("ftp", "ftp", "ftp"), "tftp": ("tftp", "tftp", "tftp"),
    "h323": ("h323-h225", "h323", "h323"), "ras": ("h323-ras", "ras", "h323"),
    "rtsp": ("rtsp", "rtsp", "rtsp"), "sqlnet": ("sqlnet", "tns", "oracle"),
    "sunrpc": ("sunrpc", "pmap", "portmapper"), "sip": ("sip", "sip", "sip"),
    "skinny": ("skinny", None, "sccp"), "mgcp": ("mgcp", "mgcp", "mgcp"),
    "pptp": ("pptp", "pptp", "pptp"), "dns": ("dns", "dns-udp", "dns"),
    "rsh": ("rsh", "rsh", "rsh"), "dcerpc": ("dcerpc", "dcerpc", "msrpc"),
}
FORTI_HELPER_FIRST_ID = 101    # ids for helpers added on top of the factory table
# FortiOS factory 'config system global' timers (FG100F show full-configuration)
FORTI_GLOBAL_TIMERS = {"tcp-halfclose-timer": 120, "tcp-halfopen-timer": 10, "tcp-rst-timer": 5,
                       "tcp-timewait-timer": 1, "udp-idle-timer": 180}
# FortiOS factory session-helper table (FortiOS 7.2, ids 1..20 in this order)
FORTI_DEFAULT_HELPERS = [("pptp", 6, 1723), ("h323", 6, 1720), ("ras", 17, 1719), ("tns", 6, 1521),
                         ("tftp", 17, 69), ("rtsp", 6, 554), ("rtsp", 6, 7070), ("rtsp", 6, 8554),
                         ("ftp", 6, 21), ("mms", 6, 1863), ("pmap", 6, 111), ("pmap", 17, 111),
                         ("sip", 17, 5060), ("dns-udp", 17, 53), ("rsh", 6, 514), ("rsh", 6, 512),
                         ("dcerpc", 6, 135), ("dcerpc", 17, 135), ("mgcp", 17, 2427), ("mgcp", 17, 2727)]


def inspections(m):
    """Effective ASA inspection: engine -> sorted [(proto, lo, hi)], plus notes.
    All service-policies (global and interface) are merged - the targets configure ALGs per device."""
    notes, eff = [], {}
    if not m.policy_maps and not m.service_policies:
        notes.append("no policy-map/service-policy in the input: ASA factory inspection policy "
                     "(global_policy / inspection_default) assumed")
        for eng in ASA_FACTORY_INSPECT:
            eff.setdefault(eng, set()).update(ASA_INSPECT_PORTS.get(eng, []))
        return {k: sorted(v) for k, v in eff.items()}, notes
    for scope, pm in m.service_policies.items():
        for cname, st in m.policy_maps.get(pm, []):
            engines = st.get("inspect", [])
            if not engines:
                continue
            if scope != "global":
                notes.append(f"inspection of policy-map {pm} on interface {scope} is applied device-wide on the target")
            mt = m.class_maps.get(cname)
            for eng in engines:
                dflt = list(ASA_INSPECT_PORTS.get(eng, []))
                if eng == "dns":
                    im = m.inspect_maps.get(st.get("inspect_maps", {}).get("dns", ""), {})
                    if im.get("tcp_inspection"):
                        dflt.append(DNS_TCP)
                        notes.append(f"DNS inspection map '{st['inspect_maps']['dns']}' has tcp-inspection: "
                                     "DNS over TCP (tcp/53) is inspected as well")
                ports = None
                if mt and mt[0] == "default-inspection":
                    ports = list(dflt)
                elif mt and mt[0] == "port":
                    ports = [(p, lo, hi) for p in mt[1] for lo, hi in mt[2]]
                elif mt and mt[0] == "acl" and mt[1] in m.acls:
                    ports = []
                    for a in m.acls[mt[1]]:
                        if a.action != "permit" or a.inactive:
                            continue
                        for at in m.ace_atoms(a):
                            if at.proto in (6, 17) and at.dports:
                                ports += [(at.proto, lo, hi) for lo, hi in at.dports]
                            else:
                                ports += dflt
                    notes.append(f"class {cname} (access-list {mt[1]}) inspection '{eng}': address match not "
                                 f"reproduced, only the ports")
                else:
                    ports = list(dflt)
                    if mt is None or mt[0] != "any":
                        notes.append(f"class {cname}: match criteria not understood, default ports used for '{eng}'")
                eff.setdefault(eng, set()).update(ports)
    return {k: sorted(v) for k, v in eff.items()}, notes


def inspect_map_notes(m):
    """Timers inside 'policy-map type inspect' maps (DCERPC pinhole, GTP, RADIUS accounting ...)
    have no equivalent on FortiOS / PAN-OS session helpers or ALGs -> report them."""
    out = []
    for name, im in m.inspect_maps.items():
        for k, v in im["timeouts"].items():
            out.append(f"inspect map '{name}' ({im['engine']}): 'timeout {k}' {v}s not converted - "
                       "the target ALG / session helper has no per-engine timer for this")
    return out


def asa_alg(eff, key, proto, port):
    eng = ALG_MAP[key][0]
    return any(p == proto and lo <= port <= hi for p, lo, hi in eff.get(eng, []))
