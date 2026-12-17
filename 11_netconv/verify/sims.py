"""Independent behavioural simulators for ASA (source), PAN-OS and FortiOS (generated text).

The PAN-OS and FortiOS simulators read ONLY the generated configuration text, never the
ASA model, so a conversion error shows up as a verdict mismatch.

Result tuple:  ('allow', egress_nameif, new_src, new_dst, new_dport) | ('deny',) | ('tobox',)
new_src may be an int (exact IP) or ('pool', lo, hi) for dynamic pools.
"""
import shlex
import ipaddress
from collections import OrderedDict
from netconv.common import ip2int, net_interval, in_intervals, in_ranges
from netconv.plan import (route_lookup, nat_ref_ivs, twice_service, flow_timeout_class, inspections,
                          asa_alg, ALG_MAP, FORTI_DEFAULT_HELPERS)


def offset_map(v, frm, to):
    (a, b), (c, d) = frm, to
    if (b - a) == (d - c):
        return v - a + c
    if c == d:
        return c
    return None


def pool_of(ivs):
    if len(ivs) == 1 and ivs[0][0] == ivs[0][1]:
        return ivs[0][0]
    return ("pool", ivs[0][0], ivs[-1][1])


# =============================================================== ASA
class AsaSim:
    def alg(self, key, proto, port):
        """Is the ALG for 'key' applied to traffic to proto/port?"""
        if not hasattr(self, "_eff"):
            self._eff = inspections(self.m)[0]
        return asa_alg(self._eff, key, proto, port)

    def __init__(self, m):
        self.m = m
        self.rules = [n for n in m.nat_ordered() if not n.inactive]
        self.own = {ip2int(i.ip) for i in m.named_ifaces() if i.ip}
        self.in_acl = {g.nameif: g.acl for g in m.access_groups if g.direction == "in" and g.acl in m.acls}
        self.glob = [g.acl for g in m.access_groups if g.direction == "global" and g.acl in m.acls]

    def ivs(self, ref, iface=None):
        return nat_ref_ivs(self.m, ref, iface)

    def svcport(self, name):
        a = self.m.svc_objs[name].atoms[0]
        return a.proto, (a.dports or a.sports)[0][0]

    def atom_match(self, a, p):
        if a.proto == "ip":
            return True
        if a.proto != p["proto"]:
            return False
        if a.proto in (6, 17):
            return (a.dports is None or in_ranges(p["dport"], a.dports)) and \
                   (a.sports is None or in_ranges(p["sport"], a.sports))
        if a.proto == 1:
            return (a.icmp_type is None or a.icmp_type == p["itype"]) and \
                   (a.icmp_code is None or a.icmp_code == p["icode"])
        return True

    def acl_eval(self, acl, src, dst, p):
        for ace in self.m.acls[acl]:
            if ace.inactive:
                continue
            if not in_intervals(src, self.m.ref_intervals(ace.src)):
                continue
            if not in_intervals(dst, self.m.ref_intervals(ace.dst)):
                continue
            if any(self.atom_match(a, p) for a in self.m.ace_atoms(ace)):
                return ace.action == "permit"
        return None

    def src_xlate(self, n, src, egress):
        if n.mapped_src[0] == "interface":
            ifn = n.mapped_if if n.mapped_if != "any" else egress
            i = self.m.iface(ifn)
            return ip2int(i.ip) if i.ip else ("ifaddr", ifn)
        mivs = self.ivs(n.mapped_src)
        if n.ntype == "dynamic":
            return pool_of(mivs)
        return offset_map(src, self.ivs(n.real_src)[0], mivs[0])

    def ivs(self, ref, iface=None):
        return nat_ref_ivs(self.m, ref, iface)

    def run(self, ingress, p):
        m = self.m
        self.last_divert = None
        src, dst, dport = p["src"], p["dst"], p.get("dport")
        nsrc, ndst, ndport = src, dst, dport
        egress = None
        hit = False
        for n in self.rules:
            if n.ntype != "static" and not (n.kind == "twice" and n.dst_mapped):
                continue
            if n.kind == "object":
                if n.mapped_if not in (ingress, "any"):
                    continue
                if n.mapped_src[0] == "interface" and n.mapped_if == "any":
                    continue
                wire, real = self.ivs(n.mapped_src, n.mapped_if), self.ivs(n.real_src)
                if not in_intervals(dst, wire):
                    continue
                if n.service:
                    pr, rp, mp = n.service
                    if p["proto"] != pr or dport != mp:
                        continue
                    ndport = rp
                ndst = offset_map(dst, wire[0], real[0])
                egress = None if n.real_if == "any" or n.route_lookup else n.real_if
                hit = True
                break
            # twice reverse
            if n.ntype == "static" and n.mapped_if in (ingress, "any") and not n.unidirectional:
                wire, real = self.ivs(n.mapped_src, n.mapped_if), self.ivs(n.real_src)
                ok = in_intervals(dst, wire) and wire != real or (in_intervals(dst, wire) and n.service)
                if ok and n.dst_real:
                    ok = in_intervals(src, self.ivs(n.dst_real))
                port_ok, nd, ns = True, dport, None
                ts = twice_service(m, n)
                if ok and ts:
                    if ts["kind"] == "dst":   # forward destination port == reverse source port
                        port_ok = p["proto"] == ts["proto"] and p.get("sport") == ts["real"]
                    else:                     # source-port NAT: reverse side matches mapped port
                        port_ok = p["proto"] == ts["proto"] and dport == ts["mapped"]
                        nd = ts["real"]
                if ok and port_ok:
                    ndst = offset_map(dst, wire[0], real[0])
                    ndport = nd
                    if n.dst_mapped and n.dst_mapped != n.dst_real:
                        nsrc = offset_map(src, self.ivs(n.dst_real)[0], self.ivs(n.dst_mapped)[0])
                    egress = None if n.real_if == "any" or n.route_lookup else n.real_if
                    hit = True
                    break
            # twice forward with destination clause
            if n.dst_mapped and n.real_if in (ingress, "any"):
                if not in_intervals(src, self.ivs(n.real_src)):
                    continue
                dm = self.ivs(n.dst_mapped, n.mapped_if)
                if not in_intervals(dst, dm):
                    continue
                nd = dport
                ts = twice_service(m, n)
                if ts and ts["kind"] == "dst":
                    if p["proto"] != ts["proto"] or dport != ts["mapped"]:
                        continue
                    nd = ts["real"]
                elif ts:   # source-port NAT never matches a forward packet with a random source port
                    if p["proto"] != ts["proto"] or p.get("sport") != ts["real"]:
                        continue
                cand_dst = offset_map(dst, dm[0], self.ivs(n.dst_real)[0])
                eg = None if n.mapped_if == "any" or n.route_lookup else n.mapped_if
                if eg is not None and route_lookup(m, cand_dst) != eg:
                    self.last_divert = n.raw
                if eg is None:
                    eg2 = route_lookup(m, cand_dst)
                    if n.mapped_if != "any" and eg2 != n.mapped_if:
                        continue
                    eg = eg2
                ndst, ndport, egress = cand_dst, nd, eg
                nsrc = src if (n.ntype == "static" and n.mapped_src == n.real_src) else self.src_xlate(n, src, eg)
                hit = True
                break
        if egress is None:
            if not hit and dst in self.own:
                return ("tobox",)
            egress = route_lookup(m, ndst)
        if egress is None:
            return ("deny",)
        # ----- access control
        if ingress == egress and not m.same_sec_intra:
            return ("deny",)
        verdict = None
        if ingress in self.in_acl:
            verdict = self.acl_eval(self.in_acl[ingress], src, ndst, dict(p, dport=ndport))
        if verdict is None and self.glob:
            for acl in self.glob:
                verdict = self.acl_eval(acl, src, ndst, dict(p, dport=ndport))
                if verdict is not None:
                    break
        if verdict is None and ingress not in self.in_acl and not self.glob:
            li, le = m.iface(ingress).seclevel, m.iface(egress).seclevel
            verdict = li > le or (li == le and ingress != egress and m.same_sec_inter) or \
                (ingress == egress and m.same_sec_intra)
        if not verdict:
            return ("deny",)
        # ----- source NAT
        if not hit:
            for n in self.rules:
                if n.kind == "twice" and n.dst_mapped:
                    continue
                if n.real_if not in (ingress, "any") or n.mapped_if not in (egress, "any"):
                    continue
                if not in_intervals(src, self.ivs(n.real_src)):
                    continue
                if n.ntype == "static" and n.service:
                    if n.kind == "object":
                        pr, rp, mp = n.service
                    else:
                        ts = twice_service(m, n)
                        pr, rp = ts["proto"], ts["real"]
                    if p["proto"] != pr or p.get("sport") != rp:
                        continue
                if n.ntype == "static" and n.mapped_src == n.real_src:
                    break
                nsrc = self.src_xlate(n, src, egress)
                break
        return ("allow", egress, nsrc, ndst, ndport if p["proto"] in (6, 17) else None,
                self.ttl(ingress, egress, src, ndst, dict(p, dport=ndport)))

    def ttl(self, ingress, egress, src, dst, p):
        """Idle timeout of the session: matching MPF class (interface policy of ingress, then egress,
        then global; first matching class) else the global 'timeout'. None = not configured."""
        m = self.m
        cls = flow_timeout_class(m, ingress, egress, src, dst, p)
        if p["proto"] in (6, 17) and cls and "idle" in cls:
            return cls["idle"]
        k = {6: "conn", 17: "udp", 1: "icmp", 132: "sctp"}.get(p["proto"])
        return m.timeout(k) if k else None


# =============================================================== PAN-OS
def pan_tokens(line):
    toks = shlex.split(line)
    out, i = [], 0
    while i < len(toks):
        if toks[i] == "[":
            j = toks.index("]", i)
            out.append(toks[i + 1:j])
            i = j + 1
        else:
            out.append(toks[i])
            i += 1
    return out


def as_list(v):
    return v if isinstance(v, list) else [v]


PAN_RULE_KEYS = {"from", "to", "source", "destination", "source-user", "application", "service",
                 "action", "description", "disabled", "source-translation", "destination-translation"}


class PanConfig:
    def __init__(self, text):
        self.ifip = {}
        self.sess = {}
        self.alg_off = set()
        self.dynif = set()
        self.zones = {}
        self.routes = []
        self.addr = {}
        self.agrp = {}
        self.svc = {}
        self.sgrp = {}
        self.apps = {}
        self.sec = OrderedDict()
        self.nat = OrderedDict()
        for line in text.splitlines():
            if not line.strip():
                continue
            t = pan_tokens(line)
            assert t[0] == "set", line
            t = t[1:]
            if t[:2] == ["network", "interface"] and t[2] in ("ethernet", "aggregate-ethernet"):
                if len(t) > 4 and t[4] == "aggregate-group":
                    continue
                rest = t[5:]
                name = t[3]
                if rest and rest[0] == "units":
                    name, rest = rest[1], rest[2:]
                if rest[:1] == ["ip"]:
                    self.ifip[name] = rest[1]
                elif rest[:1] == ["dhcp-client"] or rest[:2] == ["pppoe", "create-default-route"]:
                    self.dynif.add(name)
                    kv = dict(zip(rest[1:][::2], rest[1:][1::2])) if rest[0] == "dhcp-client" else {"create-default-route": rest[2]}
                    if kv.get("create-default-route") == "yes":
                        self.routes.append(("dyn", name, "0.0.0.0/0"))
                elif rest[:1] == ["pppoe"]:
                    self.dynif.add(name)
            elif t[0] == "zone":
                self.zones[t[1]] = as_list(t[4])
            elif t[:5] == ["network", "virtual-router", "default", "routing-table", "ip"]:
                self.routes.append((t[6], t[t.index("interface") + 1], t[t.index("destination") + 1]))
            elif t[0] == "address":
                if t[2] in ("ip-netmask", "ip-range", "fqdn"):
                    self.addr[t[1]] = (t[2], t[3])
            elif t[0] == "address-group":
                if t[2] == "static":
                    self.agrp[t[1]] = as_list(t[3])
            elif t[0] == "service":
                if "override" in t:
                    i = t.index("override") + 2
                    self.svc[t[1]]["override"] = dict(zip(t[i::2], t[i + 1::2]))
                    continue
                kv = dict(zip(t[2::2], t[3::2]))
                self.svc[t[1]] = kv
            elif t[:2] == ["shared", "alg-override"]:
                if t[4:6] == ["alg-disabled", "yes"]:
                    self.alg_off.add(t[3])
            elif t[:3] == ["deviceconfig", "setting", "session"]:
                self.sess[t[3]] = int(t[4])
            elif t[0] == "service-group":
                self.sgrp[t[1]] = as_list(t[3])
            elif t[0] == "application":
                d = self.apps.setdefault(t[1], {})
                if t[2] == "default":
                    if t[3] == "ident-by-icmp-type":
                        kv = dict(zip(t[4::2], t[5::2]))
                        d["icmp"] = (int(kv["type"]), int(kv["code"]) if "code" in kv else None)
                    elif t[3] == "ident-by-ip-protocol":
                        d["ipproto"] = int(t[4])
            elif t[:2] == ["rulebase", "security"] or t[:2] == ["rulebase", "nat"]:
                store = self.sec if t[1] == "security" else self.nat
                r = store.setdefault(t[3], {})
                i = 4
                while i < len(t):
                    k = t[i]
                    if k in ("source-translation", "destination-translation"):
                        r[k] = [x for x in t[i + 1:]]
                        break
                    r[k] = t[i + 1]
                    i += 2

    # ---- address
    def a_ivs(self, name, seen=None):
        if name == "any":
            return [(0, 0xFFFFFFFF)]
        if name in self.agrp:
            seen = seen or set()
            if name in seen:
                return []
            seen.add(name)
            return [iv for mm in self.agrp[name] for iv in self.a_ivs(mm, seen)]
        if name not in self.addr:
            return []
        typ, v = self.addr[name]
        if typ == "ip-netmask":
            n = ipaddress.IPv4Network(v, strict=False)
            return [(int(n.network_address), int(n.broadcast_address))]
        if typ == "ip-range":
            a, b = v.split("-")
            return [(ip2int(a), ip2int(b))]
        return []

    def amatch(self, names, ip):
        return any(in_intervals(ip, self.a_ivs(n)) for n in as_list(names))

    # ---- service
    @staticmethod
    def ports(spec):
        out = []
        for part in spec.split(","):
            a, _, b = part.partition("-")
            out.append((int(a), int(b or a)))
        return out

    def smatch(self, names, p, seen=None):
        return self.which_svc(names, p) is not None

    def which_svc(self, names, p):
        for n in as_list(names):
            if n == "any":
                return {}
            if n in self.sgrp:
                r = self.which_svc(self.sgrp[n], p)
                if r is not None:
                    return r
                continue
            s = self.svc[n]
            proto = {"tcp": 6, "udp": 17}[s["protocol"]]
            if p["proto"] != proto:
                continue
            if not in_ranges(p["dport"], self.ports(s["port"])):
                continue
            if "source-port" in s and not in_ranges(p["sport"], self.ports(s["source-port"])):
                continue
            return s
        return None

    def ttl(self, svc_names, p):
        c = self.c if hasattr(self, "c") else self
        if p["proto"] in (6, 17):
            s = c.which_svc(svc_names, p) if as_list(svc_names) != ["any"] else {}
            ov = (s or {}).get("override")
            if ov and "timeout" in ov:
                return int(ov["timeout"])
            # no service override: App-ID applies the identified application's own timeout,
            # the global value is only the fallback -> not deterministic from the config
            g = c.sess.get("timeout-tcp" if p["proto"] == 6 else "timeout-udp", 3600 if p["proto"] == 6 else 30)
            return f"app-id|{g}"
        if p["proto"] == 1:
            return c.sess.get("timeout-icmp", 6)
        return None

    def appmatch(self, names, p):
        for n in as_list(names):
            if n == "any":
                return True
            if n == "icmp" and p["proto"] == 1:
                return True
            a = self.apps.get(n, {})
            if "icmp" in a and p["proto"] == 1 and a["icmp"][0] == p["itype"] and \
                    (a["icmp"][1] is None or a["icmp"][1] == p["icode"]):
                return True
            if "ipproto" in a and p["proto"] == a["ipproto"]:
                return True
        return False

    # ---- routing
    def route(self, ip):
        best = None
        for ifn, cidr in self.ifip.items():
            n = ipaddress.IPv4Network(cidr, strict=False)
            if int(n.network_address) <= ip <= int(n.broadcast_address):
                if not best or n.prefixlen > best[0]:
                    best = (n.prefixlen, ifn)
        for _, ifn, cidr in self.routes:
            n = ipaddress.IPv4Network(cidr)
            if int(n.network_address) <= ip <= int(n.broadcast_address):
                if not best or n.prefixlen > best[0]:
                    best = (n.prefixlen, ifn)
        return best[1] if best else None

    def zone_of(self, ifn):
        for z, ifs in self.zones.items():
            if ifn in ifs:
                return z
        return None


class PanSim:
    def alg(self, key, proto, port):
        """PAN-OS: ALG follows App-ID on any port; only sccp/sip (teredo/unistim) can be disabled."""
        c = self.c if hasattr(self, "c") else self
        return ALG_MAP[key][2] not in c.alg_off

    def __init__(self, text, if_map):
        self.c = PanConfig(text)
        self.if_map = if_map
        self.z2n = {self.c.zone_of(eth): n for n, eth in if_map.items()}
        self.own = {ip2int(v.split("/")[0]) for v in self.c.ifip.values()}

    def run(self, ingress, p):
        c = self.c
        src, dst = p["src"], p["dst"]
        zin = c.zone_of(self.if_map[ingress])
        eif = c.route(dst)
        zto = c.zone_of(eif) if eif else None
        nsrc, ndst, ndport = src, dst, p.get("dport")
        nat_hit = False
        for name, r in c.nat.items():
            if r.get("disabled") == "yes":
                continue
            if not ({"any", zin} & set(as_list(r["from"]))):
                continue
            if r["to"] not in ("any", zto):
                continue
            if not c.amatch(r["source"], src) or not c.amatch(r["destination"], dst):
                continue
            if r["service"] != "any" and not (p["proto"] in (6, 17) and c.smatch(r["service"], p)):
                continue
            st = r.get("source-translation")
            if st:
                if st[0] == "dynamic-ip-and-port" and st[1] == "interface-address":
                    nsrc = ip2int(c.ifip[st[3]].split("/")[0]) if st[3] in c.ifip \
                        else ("ifaddr", self.z2n[c.zone_of(st[3])])
                elif st[0] in ("dynamic-ip-and-port", "dynamic-ip"):
                    ivs = c.a_ivs(st[2])
                    nsrc = pool_of(ivs)
                elif st[0] == "static-ip":
                    nsrc = offset_map(src, c.a_ivs(as_list(r["source"])[0])[0], c.a_ivs(st[2])[0])
            dt = r.get("destination-translation")
            if dt:
                kv = dict(zip(dt[0::2], dt[1::2]))
                ndst = offset_map(dst, c.a_ivs(as_list(r["destination"])[0])[0],
                                  c.a_ivs(kv["translated-address"])[0])
                if "translated-port" in kv:
                    ndport = int(kv["translated-port"])
            nat_hit = True
            break
        if not nat_hit and dst in self.own:
            owner = [i for i, cidr in c.ifip.items() if ip2int(cidr.split("/")[0]) == dst][0]
            zbox = c.zone_of(owner)
            for name, r in c.sec.items():
                if r.get("disabled") == "yes":
                    continue
                if not ({"any", zin} & set(as_list(r["from"]))) or not ({"any", zbox} & set(as_list(r["to"]))):
                    continue
                if not c.amatch(r["source"], src) or c.amatch(r["destination"], dst) == (r.get("negate-destination") == "yes"):
                    continue
                svc, app = as_list(r["service"]), as_list(r["application"])
                if svc != ["any"] and (p["proto"] not in (6, 17) or not c.smatch(svc, p)):
                    continue
                if app != ["any"] and not c.appmatch(app, p):
                    continue
                return ("tobox-allow", name) if r["action"] == "allow" else ("tobox",)
            return ("tobox-allow", "intrazone-default") if zin == zbox else ("tobox",)
        if ndst is None:
            return ("error", "destination translation size mismatch")
        eif2 = c.route(ndst)
        if not eif2:
            return ("deny",)
        zout = c.zone_of(eif2)
        for name, r in c.sec.items():
            if r.get("disabled") == "yes":
                continue
            if not ({"any", zin} & set(as_list(r["from"]))):
                continue
            if not ({"any", zout} & set(as_list(r["to"]))):
                continue
            if not c.amatch(r["source"], src) or c.amatch(r["destination"], dst) == (r.get("negate-destination") == "yes"):
                continue
            svc, app = as_list(r["service"]), as_list(r["application"])
            if svc != ["any"]:
                if p["proto"] not in (6, 17) or not c.smatch(svc, p):
                    continue
            if app != ["any"] and not c.appmatch(app, p):
                continue
            if r["action"] != "allow":
                return ("deny",)
            return ("allow", self.z2n[zout], nsrc, ndst, ndport if p["proto"] in (6, 17) else None,
                    c.ttl(svc, p))
        if zin == zout:
            return ("allow", self.z2n[zout], nsrc, ndst, ndport if p["proto"] in (6, 17) else None,
                    c.ttl(["any"], p))
        return ("deny",)


# =============================================================== FortiOS
def forti_parse(text):
    """FortiOS CLI script -> nested dicts. Top level: {'firewall policy': {id: {key: [vals]}}}.
    Nested 'config X' inside a section/entry becomes a sub-dict under key X."""
    root = OrderedDict()
    stack = []          # [(section_dict, current_entry_or_None)]
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        t = shlex.split(line)
        if t[0] == "config":
            name = " ".join(t[1:])
            if not stack:
                sec = root.setdefault(name, OrderedDict())
            else:
                parent_sec, ent = stack[-1]
                holder = ent if ent is not None else parent_sec
                sec = holder.setdefault(name, OrderedDict())
            stack.append([sec, None])
        elif t[0] == "edit":
            sec = stack[-1][0]
            stack[-1][1] = sec.setdefault(t[1], OrderedDict())
        elif t[0] == "set":
            sec, ent = stack[-1]
            (ent if ent is not None else sec)[t[1]] = t[2:]
        elif t[0] == "delete":
            stack[-1][0][t[1]] = None        # table entry deleted
        elif t[0] == "next":
            stack[-1][1] = None
        elif t[0] == "end":
            stack.pop()
        else:
            raise ValueError(f"bad FortiOS line: {raw}")
    if stack:
        raise ValueError("unterminated config block")
    return root


class FortiSim:
    def __init__(self, text, if_map, root=None):
        self.c = root if root is not None else forti_parse(text)
        self.if_map = if_map
        self.sec = lambda k: self.c.get(k, OrderedDict())
        self.ifip = {n: (v["ip"][0], v["ip"][1]) for n, v in self.sec("system interface").items() if "ip" in v}
        self.dynroutes = [n for n, v in self.sec("system interface").items()
                          if v.get("mode", ["static"])[0] in ("dhcp", "pppoe") and v.get("defaultgw", ["enable"])[0] == "enable"]
        self.zone = {}
        for z, v in self.sec("system zone").items():
            for i in v["interface"]:
                self.zone[i] = z
        self.z2n = {self.zone[port]: n for n, port in if_map.items()}
        self.own = {ip2int(a) for a, _ in self.ifip.values()}

    def a_ivs(self, name, seen=None):
        if name == "all":
            return [(0, 0xFFFFFFFF)]
        g = self.sec("firewall addrgrp")
        if name in g:
            return [iv for mm in g[name]["member"] for iv in self.a_ivs(mm)]
        a = self.sec("firewall address").get(name)
        if a is None:
            return []   # undefined (lint reports it; a real FortiGate would reject the script)
        typ = a.get("type", ["ipmask"])[0]
        if typ == "ipmask":
            return [net_interval(*a["subnet"])]
        if typ == "iprange":
            return [(ip2int(a["start-ip"][0]), ip2int(a["end-ip"][0]))]
        return []

    def amatch(self, names, ip):
        return any(in_intervals(ip, self.a_ivs(n)) for n in names)

    def smatch(self, names, p):
        for n in names:
            if n == "ALL":
                return True
            if n == "ALL_ICMP":
                if p["proto"] == 1:
                    return True
                continue
            g = self.sec("firewall service group")
            if n in g:
                if self.smatch(g[n]["member"], p):
                    return True
                continue
            s = self.sec("firewall service custom")[n]
            proto = s.get("protocol", ["TCP/UDP/SCTP"])[0]
            if proto == "TCP/UDP/SCTP":
                key = {6: "tcp-portrange", 17: "udp-portrange"}.get(p["proto"])
                if not key or key not in s:
                    continue
                for ent in s[key]:
                    d, _, sp = ent.partition(":")
                    dlo, _, dhi = d.partition("-")
                    if not int(dlo) <= p["dport"] <= int(dhi or dlo):
                        continue
                    if sp:
                        slo, _, shi = sp.partition("-")
                        if not int(slo) <= p["sport"] <= int(shi or slo):
                            continue
                    return True
            elif proto == "ICMP":
                if p["proto"] == 1 and int(s["icmptype"][0]) == p["itype"] and \
                        ("icmpcode" not in s or int(s["icmpcode"][0]) == p["icode"]):
                    return True
            elif proto == "IP":
                if p["proto"] == int(s["protocol-number"][0]):
                    return True
        return False

    def route(self, ip):
        best = None
        for ifn, (a, msk) in self.ifip.items():
            lo, hi = net_interval(a, msk)
            if lo <= ip <= hi:
                plen = 33 - (hi - lo + 1).bit_length()
                if not best or plen > best[0]:
                    best = (plen, ifn)
        for _, r in self.sec("router static").items():
            lo, hi = net_interval(*r["dst"])
            if lo <= ip <= hi:
                plen = 33 - (hi - lo + 1).bit_length()
                if not best or plen > best[0]:
                    best = (plen, r["device"][0])
        for dev in self.dynroutes:          # default route learnt via DHCP/PPPoE
            if not best:
                best = (0, dev)
        return best[1] if best else None

    @staticmethod
    def rng(s):
        a, _, b = s.partition("-")
        return (ip2int(a), ip2int(b or a))

    def run(self, ingress, p):
        src, dst = p["src"], p["dst"]
        port = self.if_map[ingress]
        zin = self.zone[port]
        ndst, ndport = dst, p.get("dport")
        vip_hit = False
        for name, v in self.sec("firewall vip").items():
            if v["extintf"][0] not in ("any", port):
                continue
            ext = self.rng(v["extip"][0])
            if not ext[0] <= dst <= ext[1]:
                continue
            if "src-filter" in v:
                ok = False
                for c in v["src-filter"]:
                    n = ipaddress.IPv4Network(c)
                    ok = ok or int(n.network_address) <= src <= int(n.broadcast_address)
                if not ok:
                    continue
            if v.get("portforward", ["disable"])[0] == "enable":
                pr = {"tcp": 6, "udp": 17}[v["protocol"][0]]
                if p["proto"] != pr or p["dport"] != int(v["extport"][0]):
                    continue
                ndport = int(v["mappedport"][0])
            ndst = offset_map(dst, ext, self.rng(v["mappedip"][0]))
            vip_hit = True
            break
        if not vip_hit and dst in self.own:
            return ("tobox",)
        if ndst is None:
            return ("error", "VIP size mismatch")
        eport = self.route(ndst)
        if not eport:
            return ("deny",)
        zout = self.zone[eport]
        pp = dict(p, dport=ndport)
        allowed = None
        mpol = None
        for pid, r in self.sec("firewall policy").items():
            if r.get("status", ["enable"])[0] == "disable":
                continue
            if not ({"any", zin} & set(r["srcintf"])) or not ({"any", zout} & set(r["dstintf"])):
                continue
            if not self.amatch(r["srcaddr"], src) or not self.amatch(r["dstaddr"], ndst):
                continue
            if not self.smatch(r["service"], pp):
                continue
            allowed = r["action"][0] == "accept"
            mpol = r
            break
        if not allowed:
            return ("deny",)
        nsrc = src
        for sid, r in self.sec("firewall central-snat-map").items():
            if r.get("status", ["enable"])[0] == "disable":
                continue
            if not ({"any", zin} & set(r["srcintf"])) or not ({"any", zout} & set(r["dstintf"])):
                continue
            if not self.amatch(r["orig-addr"], src) or not self.amatch(r["dst-addr"], ndst):
                continue
            if "protocol" in r and int(r["protocol"][0]) not in (0, p["proto"]):
                continue
            if "orig-port" in r:
                lo, _, hi = r["orig-port"][0].partition("-")
                if p["proto"] not in (6, 17) or not int(lo) <= p.get("sport", 0) <= int(hi or lo):
                    continue
            if r["nat"][0] == "enable":
                if "nat-ippool" in r:
                    pl = self.sec("firewall ippool")[r["nat-ippool"][0]]
                    lo, hi = ip2int(pl["startip"][0]), ip2int(pl["endip"][0])
                    nsrc = lo if lo == hi else ("pool", lo, hi)
                else:
                    nsrc = ip2int(self.ifip[eport][0]) if eport in self.ifip else ("ifaddr", self.z2n[zout])
                    # reverse SNAT by a static (non port-forward) VIP whose extintf is the egress
                    for vn, v in self.sec("firewall vip").items():
                        if v.get("portforward", ["disable"])[0] == "enable":
                            continue
                        if v["extintf"][0] not in ("any", eport):
                            continue
                        mp = self.rng(v["mappedip"][0])
                        if mp[0] <= src <= mp[1]:
                            nsrc = offset_map(src, mp, self.rng(v["extip"][0]))
                            break
            break
        return ("allow", self.z2n[zout], nsrc, ndst, ndport if p["proto"] in (6, 17) else None,
                self.ttl(mpol, pp))

    def alg(self, key, proto, port):
        """FortiOS: SIP/SCCP via the VoIP ALG (proxy-based, default profile) unless disabled; everything
        else via the session-helper table (factory table + edits/deletes from the script)."""
        st = self.c.get("system settings", {})
        proxy = st.get("default-voip-alg-mode", ["proxy-based"])[0] == "proxy-based"
        prof = self.c.get("voip profile", {}).get("default") or {}
        def on(sec):
            return (prof.get(sec) or {}).get("status", ["enable"])[0] != "disable"
        table = {str(i): {"name": [n], "protocol": [str(p)], "port": [str(po)]}
                 for i, (n, p, po) in enumerate(FORTI_DEFAULT_HELPERS, 1)}
        for k, v in self.c.get("system session-helper", {}).items():
            if v is None:
                table.pop(k, None)
            else:
                table[k] = v
        def helper(name):
            return any(v is not None and v["name"][0] == name and int(v["protocol"][0]) == proto and int(v["port"][0]) == port
                       for v in table.values())
        if key == "skinny":
            return proxy and on("sccp") and proto == 6 and port == 2000
        if key == "sip":
            if proxy and on("sip"):
                return port == 5060 and proto in (6, 17)
            return helper("sip")
        h = ALG_MAP[key][1]
        if key == "dns" and proto == 6:
            h = "dns-tcp"
        return helper(h)

    def which_svc(self, names, p):
        for n in names:
            if n in ("ALL",) or (n == "ALL_ICMP" and p["proto"] == 1):
                return {}
            g = self.sec("firewall service group")
            if n in g:
                r = self.which_svc(g[n]["member"], p)
                if r is not None:
                    return r
                continue
            s = self.sec("firewall service custom").get(n)
            if s is not None and self.smatch([n], p):
                return s
        return None

    def ttl(self, pol, p):
        """Idle timer of the session (FAQ FG-21-0054 priority): application list > firewall service
        'session-ttl' > firewall policy 'session-ttl' > 'config system session-ttl / config port'
        > global default (TCP: session-ttl default, UDP: system global udp-idle-timer 180, ICMP: 60).
        0 = never (same convention as the ASA's 'timeout ... 0')."""
        st = self.c.get("system session-ttl", {})
        gl = self.c.get("system global", {})
        val = lambda v: 0 if v == "never" else int(v)
        proto = p["proto"]
        if proto in (6, 17):
            s = self.which_svc(pol["service"], p) or {}
            if s.get("session-ttl", ["0"])[0] != "0":
                return val(s["session-ttl"][0])
            if pol.get("session-ttl", ["0"])[0] != "0":
                return val(pol["session-ttl"][0])
        for _, e in (st.get("port") or {}).items():
            if e is None or int(e.get("protocol", ["0"])[0]) != proto:
                continue
            if proto in (6, 17, 132):
                lo, hi = int(e.get("start-port", ["0"])[0]), int(e.get("end-port", ["0"])[0])
                if not lo <= p["dport"] <= hi:
                    continue
            return val(e.get("timeout", ["300"])[0])
        if proto == 1:
            return 60
        if proto in (6, 132):       # session-ttl default covers TCP and SCTP
            return val(st.get("default", ["3600"])[0])
        if proto == 17:
            return int(gl.get("udp-idle-timer", ["180"])[0])
        return None
