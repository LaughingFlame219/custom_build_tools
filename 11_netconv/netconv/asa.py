"""Cisco ASA (8.3+ syntax) running-config parser -> vendor-neutral model."""
from dataclasses import dataclass, field
from collections import OrderedDict
from .common import (PORT_OPS, parse_port_op, proto_num, port_num, ICMP_TYPES, is_ipv4,
                     is_mask, ip2int, net_interval, ivs_size)


# ------------------------------------------------------------------ model
@dataclass
class AddrObj:
    name: str
    kind: str            # host | subnet | range | fqdn
    v1: str = ""
    v2: str = ""
    desc: str = ""

    def intervals(self):
        if self.kind == "host":
            n = ip2int(self.v1)
            return [(n, n)]
        if self.kind == "subnet":
            return [net_interval(self.v1, self.v2)]
        if self.kind == "range":
            return [(ip2int(self.v1), ip2int(self.v2))]
        return []  # fqdn: unresolvable offline


@dataclass
class AddrGroup:
    name: str
    members: list = field(default_factory=list)   # refs
    desc: str = ""


@dataclass
class SvcAtom:
    proto: object          # 'ip' or int
    sports: list = None    # list[(lo,hi)] or None(any)
    dports: list = None
    icmp_type: int = None
    icmp_code: int = None

    def key(self):
        return (self.proto, tuple(self.sports or ()), tuple(self.dports or ()),
                self.icmp_type, self.icmp_code)


@dataclass
class SvcObj:
    name: str
    atoms: list
    desc: str = ""


@dataclass
class SvcGroup:
    name: str
    port_proto: str = None   # tcp|udp|tcp-udp for legacy port groups, None for service groups
    members: list = field(default_factory=list)  # ('obj',n)|('grp',n)|('atom',SvcAtom)|('ports',[(lo,hi)])
    desc: str = ""


@dataclass
class ProtoGroup:
    name: str
    protos: list = field(default_factory=list)  # 'ip' or int, or ('grp',name)


@dataclass
class IcmpGroup:
    name: str
    types: list = field(default_factory=list)   # ints, or ('grp',name)


@dataclass
class ACE:
    acl: str
    idx: int
    action: str
    proto: tuple          # ('proto',p)|('svcobj',n)|('svcgrp',n)|('protogrp',n)
    src: tuple
    sport: object         # None | [(lo,hi)] | ('portgrp',n)
    dst: tuple
    dport: object
    icmp: object = None   # None | (type, code) | ('icmpgrp', n)
    log: bool = False
    inactive: bool = False
    remark: str = ""
    raw: str = ""
    time_range: str = None


@dataclass
class Interface:
    hw: str
    nameif: str = None
    seclevel: int = 0
    ip: str = None
    mask: str = None
    vlan: int = None
    desc: str = ""
    shutdown: bool = False
    addr_mode: str = "static"     # static | dhcp | pppoe
    setroute: bool = False        # dhcp/pppoe 'setroute' -> default route learnt from the peer
    pppoe_group: str = None
    mtu: int = None
    members: list = field(default_factory=list)   # Port-channel / Redundant member hw names
    lacp_mode: str = None         # active | passive | on  (Port-channel)
    channel_group: int = None     # physical member of Port-channel N
    zone: str = None              # ASA traffic zone (zone-member)


@dataclass
class Route:
    nameif: str
    net: str
    mask: str
    gw: str
    metric: int = 1
    dynamic: bool = False         # learnt via dhcp/pppoe setroute


@dataclass
class NatRule:
    section: int                 # 1 manual, 2 object(auto), 3 after-auto
    kind: str                    # object | twice
    real_if: str
    mapped_if: str
    ntype: str                   # static | dynamic
    real_src: tuple              # ref
    mapped_src: tuple            # ref | ('interface',) ; None for none
    pat_interface_fallback: bool = False
    dst_mapped: tuple = None     # twice only
    dst_real: tuple = None
    service: tuple = None        # object: (proto, real_port, mapped_port); twice: (svc_a, svc_b)
    route_lookup: bool = False
    unidirectional: bool = False
    inactive: bool = False
    desc: str = ""
    obj_name: str = None
    raw: str = ""
    order: int = 0
    position: int = None          # explicit 'line N' / positional number (twice NAT)
    pat_pool: bool = False


@dataclass
class AccessGroup:
    acl: str
    direction: str              # in | out | global
    nameif: str = None


@dataclass
class Model:
    # ASA 9.x defaults ('show run all timeout'); used when the config does not set them
    TIMEOUT_DEFAULTS = {"conn": 3600, "half-closed": 600, "udp": 120, "icmp": 2, "sctp": 120,
                        "sip": 1800, "sip_media": 120, "sip-invite": 180, "sip-disconnect": 120,
                        "sip-provisional-media": 120, "sip-callinit-timeout": 32, "h225": 3600, "h323": 300,
                        "mgcp": 300, "mgcp-pat": 300, "sunrpc": 600, "xlate": 10800, "pat-xlate": 30,
                        "uauth": 300,
                        "embryonic": 30}          # 'set connection timeout embryonic' default (MPF)

    def timeout(self, k):
        return self.timeouts.get(k, self.TIMEOUT_DEFAULTS.get(k))

    hostname: str = "asa"
    names: dict = field(default_factory=dict)
    interfaces: list = field(default_factory=list)
    routes: list = field(default_factory=list)
    addr_objs: "OrderedDict[str, AddrObj]" = field(default_factory=OrderedDict)
    addr_groups: "OrderedDict[str, AddrGroup]" = field(default_factory=OrderedDict)
    svc_objs: "OrderedDict[str, SvcObj]" = field(default_factory=OrderedDict)
    svc_groups: "OrderedDict[str, SvcGroup]" = field(default_factory=OrderedDict)
    proto_groups: "OrderedDict[str, ProtoGroup]" = field(default_factory=OrderedDict)
    icmp_groups: "OrderedDict[str, IcmpGroup]" = field(default_factory=OrderedDict)
    acls: "OrderedDict[str, list]" = field(default_factory=OrderedDict)
    access_groups: list = field(default_factory=list)
    nats: list = field(default_factory=list)
    same_sec_inter: bool = False
    same_sec_intra: bool = False
    warnings: list = field(default_factory=list)
    vpdn: dict = field(default_factory=dict)        # group -> {localname, auth}
    timeouts: dict = field(default_factory=dict)    # global 'timeout' keyword -> seconds (explicit only)
    uauth: dict = field(default_factory=dict)       # {'absolute'|'inactivity': seconds}
    uauth_used: bool = False                        # 'aaa authentication match|include' present
    class_maps: dict = field(default_factory=dict)  # name -> matcher tuple
    policy_maps: dict = field(default_factory=dict) # name -> [(class, {idle, half_closed, ...})]
    service_policies: dict = field(default_factory=dict)  # 'global' | nameif -> policy-map
    inspect_maps: dict = field(default_factory=dict)  # 'policy-map type inspect' name -> {engine, tcp_inspection, timeouts}
    sysopt_timewait: bool = False                   # 'sysopt connection timewait'
    arp_timeout: int = None                         # 'arp timeout <sec>' (explicit only)

    # ---------- lookups
    def iface(self, nameif):
        for i in self.interfaces:
            if i.nameif == nameif:
                return i
        return None

    def named_ifaces(self):
        return [i for i in self.interfaces if i.nameif]

    def warn(self, lineno, line, msg):
        self.warnings.append((lineno, line.strip(), msg))

    # ---------- address resolution
    def ref_intervals(self, ref, _seen=None):
        k = ref[0]
        if k == "any":
            return [(0, 0xFFFFFFFF)]
        if k == "inline":
            return ref[1].intervals()
        if k == "ivs":
            return list(ref[1])
        if k == "iface":
            i = self.iface(ref[1])
            n = ip2int(i.ip)
            return [(n, n)]
        if k == "obj":
            return self.addr_objs[ref[1]].intervals()
        if k == "grp":
            _seen = _seen or set()
            if ref[1] in _seen:
                return []
            _seen.add(ref[1])
            out = []
            for m in self.addr_groups[ref[1]].members:
                out += self.ref_intervals(m, _seen)
            return out
        raise KeyError(ref)

    def ref_single_obj(self, ref):
        """AddrObj if the ref denotes exactly one host/subnet/range, else None."""
        if ref[0] == "inline":
            return ref[1]
        if ref[0] == "obj":
            return self.addr_objs[ref[1]]
        if ref[0] == "grp":
            g = self.addr_groups[ref[1]]
            if len(g.members) == 1:
                return self.ref_single_obj(g.members[0])
        return None

    # ---------- service resolution
    def svc_ref_atoms(self, ref, _seen=None):
        k = ref[0]
        if k == "atom":
            return [ref[1]]
        if k == "obj":
            return list(self.svc_objs[ref[1]].atoms)
        if k == "grp":
            _seen = _seen or set()
            if ref[1] in _seen:
                return []
            _seen.add(ref[1])
            g = self.svc_groups[ref[1]]
            out = []
            for m in g.members:
                if m[0] == "ports":
                    protos = {"tcp": [6], "udp": [17], "tcp-udp": [6, 17]}[g.port_proto]
                    out += [SvcAtom(p, None, list(m[1])) for p in protos]
                else:
                    out += self.svc_ref_atoms(m, _seen)
            return out
        raise KeyError(ref)

    def port_group_ranges(self, name, _seen=None):
        _seen = _seen or set()
        if name in _seen:
            return []
        _seen.add(name)
        out = []
        for m in self.svc_groups[name].members:
            if m[0] == "ports":
                out += m[1]
            elif m[0] == "grp":
                out += self.port_group_ranges(m[1], _seen)
        return out

    def proto_group_list(self, name, _seen=None):
        _seen = _seen or set()
        _seen.add(name)
        out = []
        for p in self.proto_groups[name].protos:
            if isinstance(p, tuple):
                if p[1] not in _seen:
                    out += self.proto_group_list(p[1], _seen)
            else:
                out.append(p)
        return out

    def icmp_group_list(self, name, _seen=None):
        _seen = _seen or set()
        _seen.add(name)
        out = []
        for t in self.icmp_groups[name].types:
            if isinstance(t, tuple):
                if t[1] not in _seen:
                    out += self.icmp_group_list(t[1], _seen)
            else:
                out.append(t)
        return out

    def ace_atoms(self, ace):
        """Flatten an ACE's protocol/port/icmp spec into SvcAtoms."""
        k = ace.proto[0]
        if k == "atoms":
            return list(ace.proto[1])
        if k in ("svcobj", "svcgrp"):
            return self.svc_ref_atoms(("obj" if k == "svcobj" else "grp", ace.proto[1]))
        protos = [ace.proto[1]] if k == "proto" else self.proto_group_list(ace.proto[1])
        sp = ace.sport
        if isinstance(sp, tuple):
            sp = self.port_group_ranges(sp[1])
        dp = ace.dport
        if isinstance(dp, tuple):
            dp = self.port_group_ranges(dp[1])
        atoms = []
        for p in protos:
            if p in (6, 17):
                atoms.append(SvcAtom(p, sp, dp))
            elif p == 1 and ace.icmp is not None:
                if isinstance(ace.icmp, tuple) and ace.icmp[0] == "icmpgrp":
                    for t in self.icmp_group_list(ace.icmp[1]):
                        atoms.append(SvcAtom(1, icmp_type=t))
                else:
                    atoms.append(SvcAtom(1, icmp_type=ace.icmp[0], icmp_code=ace.icmp[1]))
            else:
                atoms.append(SvcAtom(p))
        return atoms

    # ---------- NAT ordering (ASA precedence: section1, section2 sorted, section3)
    def nat_ordered(self):
        def placed(sec):
            out = []
            for n in [x for x in self.nats if x.section == sec]:
                if n.position:   # 'nat (a,b) N ...' / 'line N' inserts before the current rule N
                    out.insert(min(max(n.position, 1), len(out) + 1) - 1, n)
                else:
                    out.append(n)
            return out
        s1, s3 = placed(1), placed(3)
        s2 = [n for n in self.nats if n.section == 2]

        def k(n):
            ivs = self.ref_intervals(n.real_src)
            return (0 if n.ntype == "static" else 1, ivs_size(ivs) if ivs else 2**33,
                    ivs[0][0] if ivs else 0, n.obj_name or "")
        return s1 + sorted(s2, key=k) + s3


# ------------------------------------------------------------------ parser
class ParseError(Exception):
    pass


_IF_PREFIX = ["GigabitEthernet", "TenGigabitEthernet", "FortyGigabitEthernet", "HundredGigabitEthernet",
              "Ethernet", "Management", "Port-channel", "Redundant", "Vlan", "BVI", "Tunnel"]


def norm_ifname(tokens):
    """'redundant 1' / 'GigabitEthernet 1/2' / 'gi0/1' / 'po1' -> canonical ASA name."""
    s = "".join(tokens)
    import re as _re
    mm = _re.match(r"([A-Za-z-]+)(.*)$", s)
    if not mm:
        return s
    word, rest = mm.group(1), mm.group(2)
    if word in _IF_PREFIX:
        return s
    cands = [p for p in _IF_PREFIX if p.lower().startswith(word.lower())]
    if len(cands) > 1:
        cands = [p for p in cands if p.lower() == word.lower()] or \
                ([p for p in cands if p == "GigabitEthernet"] if word.lower().startswith("gi") else cands)
    return (cands[0] + rest) if len(cands) == 1 else s


TIMEOUT_KEYWORDS = ["conn", "half-closed", "udp", "icmp", "icmp-error", "sctp", "xlate", "pat-xlate",
                    "sunrpc", "h323", "h225", "mgcp", "mgcp-pat", "sip", "sip_media", "sip-invite",
                    "sip-disconnect", "sip-provisional-media", "sip-callinit-timeout", "uauth",
                    "tcp-proxy-reassembly",
                    "floating-conn", "conn-holddown", "gsn", "igp-stale-route"]


def timeout_keyword(k):
    """ASA 'timeout' keyword -> (canonical keyword, warning or None). The ASA CLI accepts unambiguous
    abbreviations (half -> half-closed); an unknown word one typo away from a keyword is taken as that
    keyword with a warning, anything else is reported."""
    import difflib
    if k in TIMEOUT_KEYWORDS:
        return k, None
    pre = [w for w in TIMEOUT_KEYWORDS if w.startswith(k)]
    if len(pre) == 1 or (k in TIMEOUT_KEYWORDS):
        return pre[0], None
    exact = [w for w in pre if w == k]
    if exact:
        return k, None
    if len(pre) > 1:
        # 'conn' is both a keyword and a prefix of conn-holddown: the shortest exact-length match wins
        short = min(pre, key=len)
        if all(w.startswith(short) for w in pre):
            return short, None
        return None, f"ambiguous timeout keyword '{k}' ({', '.join(pre)}) - ignored"
    close = difflib.get_close_matches(k, TIMEOUT_KEYWORDS, n=1, cutoff=0.85)
    if close:
        return close[0], f"timeout keyword '{k}' read as '{close[0]}' (not an ASA keyword - typo?)"
    return None, f"unknown timeout keyword '{k}' - ignored"


def hms(tok):
    """'1:30:00' / '0:0:2' -> seconds"""
    parts = [int(x) for x in tok.split(":")]
    if len(parts) != 3:
        raise ValueError(f"bad time value '{tok}'")
    return parts[0] * 3600 + parts[1] * 60 + parts[2]


def _expand(tok, word, minlen):
    return word if len(tok) >= minlen and word.startswith(tok) else tok


def parse_asa(text):
    m = Model()
    ctx = None          # (kind, obj)
    ace_counter = {}
    pending_remark = {}
    nat_order = 0
    lines = text.splitlines()

    def resolve_name(tok):
        return m.names.get(tok, tok)

    def addr_ref(tokens, i, lineno, line):
        t = tokens[i]
        if t in ("any", "any4"):
            return ("any",), i + 1
        if t == "any6":
            raise ParseError("IPv6 'any6' is not supported")
        if t == "host":
            ip = resolve_name(tokens[i + 1])
            if not is_ipv4(ip):
                raise ParseError(f"unsupported host '{tokens[i+1]}'")
            return ("inline", AddrObj(f"H_{ip}", "host", ip)), i + 2
        if t == "object":
            if tokens[i + 1] not in m.addr_objs:
                raise ParseError(f"undefined network object '{tokens[i+1]}'")
            return ("obj", tokens[i + 1]), i + 2
        if t == "object-group":
            if tokens[i + 1] not in m.addr_groups:
                raise ParseError(f"undefined network object-group '{tokens[i+1]}'")
            return ("grp", tokens[i + 1]), i + 2
        if t == "interface":
            if not m.iface(tokens[i + 1]) or not m.iface(tokens[i + 1]).ip:
                raise ParseError(f"interface '{tokens[i+1]}' has no IP")
            return ("iface", tokens[i + 1]), i + 2
        ip = resolve_name(t)
        if is_ipv4(ip) and i + 1 < len(tokens) and is_mask(tokens[i + 1]):
            mask = tokens[i + 1]
            if mask == "255.255.255.255":
                return ("inline", AddrObj(f"H_{ip}", "host", ip)), i + 2
            return ("inline", AddrObj(f"N_{ip}_{mask}", "subnet", ip, mask)), i + 2
        if "/" in t or ":" in t:
            raise ParseError("IPv6 address is not supported")
        raise ParseError(f"cannot parse address at '{t}'")

    def parse_svc_spec(tokens, i):
        """'tcp [source OP..] [destination OP..]' / 'tcp eq 80' / 'icmp echo' / 'ip' -> atoms"""
        p = tokens[i]
        i += 1
        if p == "tcp-udp":
            protos = [6, 17]
        else:
            protos = [proto_num(p)]
        sp = dp = None
        itype = icode = None
        if protos[0] in (6, 17):
            while i < len(tokens):
                if tokens[i] == "source":
                    sp, i = parse_port_op(tokens, i + 1)
                elif tokens[i] == "destination":
                    dp, i = parse_port_op(tokens, i + 1)
                elif tokens[i] in PORT_OPS:  # legacy: service-object tcp eq 80
                    dp, i = parse_port_op(tokens, i)
                else:
                    break
        elif protos[0] == 1 and i < len(tokens):
            t = tokens[i]
            itype = int(t) if t.isdigit() else ICMP_TYPES[t]
            i += 1
            if i < len(tokens) and tokens[i].isdigit():
                icode = int(tokens[i])
                i += 1
        return [SvcAtom(pp, sp, dp, itype, icode) for pp in protos], i

    for lineno, raw in enumerate(lines, 1):
        line = raw.rstrip()
        if not line.strip() or line.startswith(("!", ":")) or line.strip().startswith("!"):
            continue
        indented = line.startswith(" ")
        tokens = line.split()
        if not indented:
            ctx = None
        try:
            # ---------------- sub-mode lines
            if indented:
                if ctx is None:
                    continue
                kind, obj = ctx
                t0 = tokens[0]
                if kind == "interface":
                    if t0 == "nameif":
                        obj.nameif = tokens[1]
                    elif t0 == "security-level":
                        obj.seclevel = int(tokens[1])
                    elif t0 == "ip" and tokens[1] == "address":
                        if tokens[2] in ("dhcp", "pppoe"):
                            obj.addr_mode = tokens[2]
                            obj.setroute = "setroute" in tokens
                        elif not is_ipv4(tokens[2]):
                            m.warn(lineno, line, "IPv6/unsupported address ignored")
                        else:
                            obj.ip, obj.mask = tokens[2], tokens[3]
                            if "pppoe" in tokens:
                                obj.addr_mode = "pppoe"
                                obj.setroute = "setroute" in tokens
                            if "standby" in tokens:
                                m.warn(lineno, line, "failover standby IP ignored (configure HA separately)")
                    elif t0 == "pppoe" and tokens[1:4] == ["client", "vpdn", "group"]:
                        obj.pppoe_group = tokens[4]
                    elif t0 == "channel-group":
                        obj.channel_group = int(tokens[1])
                        mode = tokens[3] if len(tokens) > 3 and tokens[2] == "mode" else "on"
                        m.__dict__.setdefault("_pc", {}).setdefault(obj.channel_group, []).append((obj.hw, mode))
                    elif t0 == "member-interface":
                        obj.members.append(norm_ifname(tokens[1:]))
                    elif t0 == "zone-member":
                        obj.zone = tokens[1]
                    elif t0 in ("lacp", "port-channel"):
                        pass
                    elif t0 == "vlan":
                        obj.vlan = int(tokens[1])
                    elif t0 == "description":
                        obj.desc = line.split("description", 1)[1].strip()
                    elif t0 == "shutdown":
                        obj.shutdown = True
                    elif t0 in ("no", "switchport", "speed", "duplex", "mtu", "management-only", "nve-only"):
                        if t0 == "switchport" and len(tokens) >= 4 and tokens[1] == "access":
                            obj.vlan_access = int(tokens[3])
                    else:
                        m.warn(lineno, line, "interface sub-command ignored")
                elif kind == "object network":
                    if t0 == "host":
                        obj.kind, obj.v1 = "host", resolve_name(tokens[1])
                    elif t0 == "subnet":
                        if not is_ipv4(tokens[1]):
                            raise ParseError("IPv6 subnet not supported")
                        obj.kind, obj.v1, obj.v2 = "subnet", tokens[1], tokens[2]
                    elif t0 == "range":
                        obj.kind, obj.v1, obj.v2 = "range", tokens[1], tokens[2]
                    elif t0 == "fqdn":
                        obj.kind = "fqdn"
                        obj.v1 = tokens[-1]
                    elif t0 == "description":
                        obj.desc = line.split("description", 1)[1].strip()
                    elif t0 == "nat":
                        nat_order += 1
                        m.nats.append(_parse_object_nat(m, obj.name, tokens, line, nat_order))
                    else:
                        m.warn(lineno, line, "object network sub-command ignored")
                elif kind == "object service":
                    if t0 == "service":
                        atoms, _ = parse_svc_spec(tokens, 1)
                        obj.atoms = atoms
                    elif t0 == "description":
                        obj.desc = line.split("description", 1)[1].strip()
                elif kind == "og network":
                    if t0 == "network-object":
                        if tokens[1] == "host":
                            ip = resolve_name(tokens[2])
                            obj.members.append(("inline", AddrObj(f"H_{ip}", "host", ip)))
                        elif tokens[1] == "object":
                            if tokens[2] not in m.addr_objs:
                                raise ParseError(f"undefined object '{tokens[2]}'")
                            obj.members.append(("obj", tokens[2]))
                        else:
                            ip = resolve_name(tokens[1])
                            if not is_ipv4(ip):
                                raise ParseError("IPv6 network-object not supported")
                            if tokens[2] == "255.255.255.255":
                                obj.members.append(("inline", AddrObj(f"H_{ip}", "host", ip)))
                            else:
                                obj.members.append(("inline", AddrObj(f"N_{ip}_{tokens[2]}", "subnet", ip, tokens[2])))
                    elif t0 == "group-object":
                        obj.members.append(("grp", tokens[1]))
                    elif t0 == "description":
                        obj.desc = line.split("description", 1)[1].strip()
                elif kind == "og service":
                    if t0 == "port-object":
                        r, _ = parse_port_op(tokens, 1)
                        obj.members.append(("ports", r))
                    elif t0 == "service-object":
                        if tokens[1] == "object":
                            obj.members.append(("obj", tokens[2]))
                        else:
                            atoms, _ = parse_svc_spec(tokens, 1)
                            obj.members += [("atom", a) for a in atoms]
                    elif t0 == "group-object":
                        obj.members.append(("grp", tokens[1]))
                    elif t0 == "description":
                        obj.desc = line.split("description", 1)[1].strip()
                elif kind == "og protocol":
                    if t0 == "protocol-object":
                        obj.protos.append(proto_num(tokens[1]))
                    elif t0 == "group-object":
                        obj.protos.append(("grp", tokens[1]))
                elif kind == "class-map":
                    if t0 == "match":
                        if tokens[1] == "access-list":
                            m.class_maps[obj] = ("acl", tokens[2])
                        elif tokens[1] == "port":
                            proto = {"tcp": [6], "udp": [17], "tcp-udp": [6, 17]}[tokens[2]]
                            r, _ = parse_port_op(tokens, 3)
                            m.class_maps[obj] = ("port", proto, r)
                        elif tokens[1] == "any":
                            m.class_maps[obj] = ("any",)
                        elif tokens[1] == "default-inspection-traffic":
                            m.class_maps[obj] = ("default-inspection",)
                        else:
                            m.class_maps[obj] = ("unsupported", " ".join(tokens[1:]))
                elif kind == "policy-map":
                    if t0 == "class":
                        ex = [c for c in obj["classes"] if c["class"] == tokens[1]]
                        if ex:
                            obj["cur"] = ex[0]
                        else:
                            obj["cur"] = {"class": tokens[1]}
                            obj["classes"].append(obj["cur"])
                    elif t0 == "set" and tokens[1:3] == ["connection", "timeout"] and obj.get("cur") is not None:
                        i = 3
                        cur = obj["cur"]
                        while i < len(tokens):
                            k = tokens[i]
                            if k in ("idle", "embryonic", "half-closed"):
                                cur[k.replace("-", "_")] = hms(tokens[i + 1])
                                i += 2
                                if k == "idle" and i < len(tokens) and tokens[i] == "reset":
                                    cur["idle_reset"] = True
                                    i += 1
                            elif k == "dcd":
                                cur["dcd"] = True
                                i += 1
                                while i < len(tokens) and (":" in tokens[i] or tokens[i].isdigit()):
                                    i += 1
                            else:
                                raise ParseError(f"unknown connection timeout option '{k}'")
                    elif t0 == "set" and tokens[1] == "connection" and obj.get("cur") is not None:
                        obj["cur"].setdefault("other", []).append(" ".join(tokens[1:]))
                    elif t0 in ("inspect", "no") and obj.get("cur") is not None and \
                            (t0 == "inspect" or tokens[1:2] == ["inspect"]):
                        k = tokens[1:] if t0 == "inspect" else tokens[2:]
                        eng = k[0]
                        if eng in ("h323", "icmp") and len(k) > 1 and k[1] in ("h225", "ras", "error"):
                            eng = f"{eng}-{k[1]}"
                        lst = obj["cur"].setdefault("inspect", [])
                        if t0 == "inspect":
                            if eng not in lst:
                                lst.append(eng)
                            rest = k[2:] if eng in ("h323-h225", "h323-ras", "icmp-error") else k[1:]
                            if rest:
                                obj["cur"].setdefault("inspect_maps", {})[eng] = rest[0]
                        elif eng in lst:
                            lst.remove(eng)
                        else:
                            obj["cur"].setdefault("no_inspect", []).append(eng)
                elif kind == "inspect-map":
                    if t0 == "tcp-inspection":
                        obj["tcp_inspection"] = True
                    elif t0 == "no" and tokens[1:2] == ["tcp-inspection"]:
                        obj["tcp_inspection"] = False
                    elif t0 == "timeout" and len(tokens) >= 3 and ":" in tokens[-1]:
                        obj["timeouts"][" ".join(tokens[1:-1])] = hms(tokens[-1])
                elif kind == "og icmp":
                    if t0 == "icmp-object":
                        t = tokens[1]
                        obj.types.append(int(t) if t.isdigit() else ICMP_TYPES[t])
                    elif t0 == "group-object":
                        obj.types.append(("grp", tokens[1]))
                continue

            # ---------------- top-level lines
            t0 = tokens[0]
            if t0 == "hostname":
                m.hostname = tokens[1]
            elif t0 == "name" and len(tokens) >= 3:
                m.names[tokens[2]] = tokens[1]
            elif t0 == "interface":
                hw = norm_ifname(tokens[1:])
                itf = next((x for x in m.interfaces if x.hw == hw), None)
                if itf is None:
                    itf = Interface(hw=hw)
                    m.interfaces.append(itf)
                ctx = ("interface", itf)
            elif t0 == "object" and tokens[1] == "network":
                o = m.addr_objs.get(tokens[2]) or AddrObj(tokens[2], "host")
                m.addr_objs[tokens[2]] = o
                ctx = ("object network", o)
            elif t0 == "object" and tokens[1] == "service":
                o = m.svc_objs.get(tokens[2]) or SvcObj(tokens[2], [])
                m.svc_objs[tokens[2]] = o
                ctx = ("object service", o)
            elif t0 == "object-group":
                typ, name = tokens[1], tokens[2]
                if typ == "network":
                    g = m.addr_groups.setdefault(name, AddrGroup(name))
                    ctx = ("og network", g)
                elif typ == "service":
                    g = m.svc_groups.setdefault(name, SvcGroup(name, tokens[3] if len(tokens) > 3 else None))
                    ctx = ("og service", g)
                elif typ == "protocol":
                    g = m.proto_groups.setdefault(name, ProtoGroup(name))
                    ctx = ("og protocol", g)
                elif typ == "icmp-type":
                    g = m.icmp_groups.setdefault(name, IcmpGroup(name))
                    ctx = ("og icmp", g)
                else:
                    m.warn(lineno, line, f"object-group type '{typ}' not supported (skipped)")
            elif t0 == "access-list":
                import re as _re
                if len(tokens) > 1 and (tokens[1] == "cached" or tokens[1].endswith(";")):
                    continue        # 'show access-list' header lines
                # 'show access-list' decorations: (hitcnt=N) and trailing hash
                tokens = [t for t in tokens if not _re.fullmatch(r"\(hitcnt=\d+\)", t)]
                while tokens and _re.fullmatch(r"0x[0-9a-fA-F]+", tokens[-1]):
                    tokens.pop()
                name = tokens[1]
                rest = tokens[2:]
                if rest and rest[0] == "line":
                    rest = rest[2:]
                if rest[0] == "remark":
                    pending_remark[name] = line.split("remark", 1)[1].strip()
                    continue
                if rest[0] in ("standard", "webtype", "ethertype"):
                    m.warn(lineno, line, f"{rest[0]} ACL not converted (used for VPN/route-map etc.)")
                    continue
                rest[0] = _expand(rest[0], "extended", 2)
                if rest[0] == "extended":
                    rest = rest[1:]
                rest[0] = _expand(_expand(rest[0], "permit", 2), "deny", 2)
                if rest[0] not in ("permit", "deny"):
                    raise ParseError("unrecognised access-list syntax")
                ace = _parse_ace(m, name, rest, addr_ref, lineno, line)
                ace_counter[name] = ace_counter.get(name, 0) + 1
                ace.idx = ace_counter[name]
                ace.remark = pending_remark.pop(name, "")
                ace.raw = line.strip()
                m.acls.setdefault(name, []).append(ace)
                if ace.time_range:
                    m.warn(lineno, line, f"time-range '{ace.time_range}' ignored (rule converted as always active)")
            elif t0 == "access-group":
                acl = tokens[1]
                if "control-plane" in tokens:
                    m.warn(lineno, line, "control-plane (to-the-box) access-group not converted: use the "
                                         "target's management/interface access settings")
                elif tokens[2] == "global":
                    m.access_groups.append(AccessGroup(acl, "global"))
                else:
                    m.access_groups.append(AccessGroup(acl, tokens[2], tokens[4]))
                    if tokens[2] == "out":
                        m.warn(lineno, line, "outbound access-group: converted as destination-zone rules; "
                                             "ASA in+out double check semantics are NOT reproduced exactly")
            elif t0 == "route":
                if not is_ipv4(tokens[2]):
                    m.warn(lineno, line, "non-IPv4 route ignored")
                else:
                    metric = int(tokens[5]) if len(tokens) > 5 and tokens[5].isdigit() else 1
                    m.routes.append(Route(tokens[1], tokens[2], tokens[3], tokens[4], metric))
                    if len(tokens) > 6:
                        m.warn(lineno, line, "route options (track/tunneled) ignored")
            elif t0 == "nat":
                if len(tokens) > 1 and tokens[1].startswith("(") and "," not in tokens[1]:
                    m.warn(lineno, line, "pre-8.3 NAT syntax not supported; migrate to 8.3+ first")
                else:
                    nat_order += 1
                    m.nats.append(_parse_twice_nat(m, tokens, line, nat_order))
            elif t0 in ("static", "global"):
                m.warn(lineno, line, "pre-8.3 NAT syntax not supported; migrate to 8.3+ first")
            elif t0 == "mtu" and len(tokens) == 3 and tokens[2].isdigit():
                m.__dict__.setdefault("_mtu", {})[tokens[1]] = int(tokens[2])
            elif t0 == "vpdn":
                if tokens[1] == "group":
                    g = m.vpdn.setdefault(tokens[2], {})
                    if tokens[3] == "localname":
                        g["localname"] = tokens[4]
                    elif tokens[3:5] == ["ppp", "authentication"]:
                        g["auth"] = tokens[5]
                elif tokens[1] == "username":
                    m.__dict__.setdefault("_vpdn_users", set()).add(tokens[2])
            elif t0 == "zone":
                if "zone" not in getattr(m, "_once", set()):
                    m.__dict__.setdefault("_once", set()).add("zone")
                    m.warn(lineno, line, "traffic zone: member interfaces are converted as separate zones "
                                         "(asymmetric/ECMP handling is native on the target) - review")
            elif t0 == "timeout":
                i = 1
                while i < len(tokens):
                    k = tokens[i]
                    if k == "igp" and i + 2 < len(tokens):
                        k, i = "igp-stale-route", i + 1
                    k2, why = timeout_keyword(k)
                    if why:
                        m.warn(lineno, line, why)
                    if i + 1 < len(tokens) and ":" in tokens[i + 1]:
                        if k2:
                            m.timeouts[k2] = hms(tokens[i + 1])
                        i += 2
                        while i < len(tokens) and tokens[i] in ("absolute", "inactivity"):
                            if k2 == "uauth":     # 'uauth 0:5:0 absolute uauth 0:4:0 inactivity'
                                m.uauth[tokens[i]] = m.timeouts["uauth"]
                            i += 1
                        if k2 == "uauth" and not (i - 1 >= 0 and tokens[i - 1] in ("absolute", "inactivity")):
                            m.uauth["absolute"] = m.timeouts["uauth"]
                    else:
                        i += 1
            elif t0 == "class-map":
                if tokens[1] == "type":
                    ctx = None
                else:
                    ctx = ("class-map", tokens[1])
            elif t0 == "policy-map":
                if tokens[1] == "type":
                    ctx = None
                    if len(tokens) >= 5 and tokens[2] == "inspect":
                        im = m.inspect_maps.setdefault(tokens[4], {"engine": tokens[3], "tcp_inspection": None,
                                                                   "timeouts": {}})
                        ctx = ("inspect-map", im)
                else:
                    pms = m.__dict__.setdefault("_pm", {})
                    pm = pms.setdefault(tokens[1], {"classes": [], "cur": None})   # re-entry merges
                    pm["cur"] = None
                    ctx = ("policy-map", pm)
            elif t0 == "service-policy":
                if tokens[2] == "global":
                    m.service_policies["global"] = tokens[1]
                elif tokens[2] == "interface":
                    m.service_policies[tokens[3]] = tokens[1]
            elif t0 == "same-security-traffic":
                if tokens[-1] == "inter-interface":
                    m.same_sec_inter = True
                elif tokens[-1] == "intra-interface":
                    m.same_sec_intra = True
            elif t0 == "sysopt" and tokens[1:3] == ["connection", "timewait"]:
                m.sysopt_timewait = True
            elif t0 == "no" and tokens[1:4] == ["sysopt", "connection", "timewait"]:
                m.sysopt_timewait = False
            elif t0 == "arp" and len(tokens) == 3 and tokens[1] == "timeout" and tokens[2].isdigit():
                m.arp_timeout = int(tokens[2])
            elif t0 == "aaa" and tokens[1:2] == ["authentication"] and \
                    len(tokens) > 2 and tokens[2] in ("match", "include"):
                m.uauth_used = True       # cut-through proxy authentication -> uauth timer matters
            elif t0 in ("names", "ASA", "domain-name", "enable", "passwd", "ftp", "clock",
                        "dns", "pager", "logging", "mtu", "icmp", "asdm", "arp",
                        "user-identity", "aaa", "http", "snmp-server", "telnet", "ssh",
                        "console", "threat-detection", "dhcpd", "prompt", "Cryptochecksum", "username", "no",
                        "crypto", "tunnel-group", "group-policy", "webvpn", "ntp",
                        "dynamic-access-policy-record", "failover", "monitor-interface",
                        "boot", "license", "firewall", "call-home", "profile", "time-range",
                        "service", "sysopt", "ip", "route-map", "router", "end", "terminal",
                        "vpn-sessiondb", "management-access", "anyconnect", "flow-export",
                        "nat-control", "mac-address", "multicast-routing", "fragment",
                        "jumbo-frame", "priority-queue", "quit", "exit", "dhcpd", "inspect",
                        "class", "match", "parameters", "object-group-search", "asp", "ecmp"):
                if t0 in ("crypto", "tunnel-group", "group-policy", "webvpn", "failover",
                          "time-range", "route-map", "router") and t0 not in getattr(m, "_once", set()):
                    m.__dict__.setdefault("_once", set()).add(t0)
                    m.warn(lineno, line, f"'{t0}' configuration is not converted (out of scope) - review manually")
            else:
                m.warn(lineno, line, "unrecognised top-level command ignored")
        except (ParseError, ValueError, KeyError, IndexError) as e:
            m.warn(lineno, line, f"PARSE ERROR: {e} (line skipped)")
    m.__dict__.pop("_once", None)
    for grp, mem in m.__dict__.pop("_pc", {}).items():
        pc = next((x for x in m.interfaces if x.hw == f"Port-channel{grp}"), None)
        if pc is None:
            pc = Interface(hw=f"Port-channel{grp}")
            m.interfaces.append(pc)
        pc.members = [h for h, _ in mem]
        pc.lacp_mode = mem[0][1]
    for nameif, mtu in m.__dict__.pop("_mtu", {}).items():
        i = m.iface(nameif)
        if i:
            i.mtu = mtu
    for i in m.named_ifaces():
        if i.addr_mode != "static" and i.setroute and not any(
                r.net == "0.0.0.0" and r.mask == "0.0.0.0" for r in m.routes):
            m.routes.append(Route(i.nameif, "0.0.0.0", "0.0.0.0", None, 1, dynamic=True))
        if i.addr_mode == "pppoe" and i.pppoe_group and i.pppoe_group not in m.vpdn:
            m.warn(0, f"interface {i.hw}", f"vpdn group '{i.pppoe_group}' not defined")
    m.__dict__.pop("_vpdn_users", None)
    for name, pm in m.__dict__.pop("_pm", {}).items():
        m.policy_maps[name] = [(c["class"], {k: v for k, v in c.items() if k != "class"}) for c in pm["classes"]]
    _post_checks(m)
    return m


def _parse_ace(m, name, rest, addr_ref, lineno, line):
    action = rest[0]
    i = 1
    t = rest[i]
    if t == "object-group":
        g = rest[i + 1]
        if g in m.svc_groups:
            proto = ("svcgrp", g)
        elif g in m.proto_groups:
            proto = ("protogrp", g)
        else:
            raise ParseError(f"undefined service/protocol group '{g}'")
        i += 2
    elif t == "object":
        if rest[i + 1] not in m.svc_objs:
            raise ParseError(f"undefined service object '{rest[i+1]}'")
        proto = ("svcobj", rest[i + 1])
        i += 2
    else:
        proto = ("proto", proto_num(t))
        i += 1
    if proto[0] == "protogrp":
        plist = m.proto_group_list(proto[1])
        ported = plist and all(p in (6, 17) for p in plist)
    else:
        ported = proto[0] == "proto" and proto[1] in (6, 17)
    src, i = addr_ref(rest, i, lineno, line)
    sport = None
    if ported and i < len(rest):
        if rest[i] in PORT_OPS:
            sport, i = parse_port_op(rest, i)
        elif rest[i] == "object-group" and rest[i + 1] in m.svc_groups:
            sport, i = ("portgrp", rest[i + 1]), i + 2
    dst, i = addr_ref(rest, i, lineno, line)
    dport = None
    icmp = None
    if ported and i < len(rest):
        if rest[i] in PORT_OPS:
            dport, i = parse_port_op(rest, i)
        elif rest[i] == "object-group" and rest[i + 1] in m.svc_groups:
            dport, i = ("portgrp", rest[i + 1]), i + 2
    if proto == ("proto", 1) and i < len(rest):
        if rest[i] == "object-group" and rest[i + 1] in m.icmp_groups:
            icmp, i = ("icmpgrp", rest[i + 1]), i + 2
        elif rest[i] in ICMP_TYPES or rest[i].isdigit():
            ty = int(rest[i]) if rest[i].isdigit() else ICMP_TYPES[rest[i]]
            i += 1
            code = None
            if i < len(rest) and rest[i].isdigit():
                code = int(rest[i])
                i += 1
            icmp = (ty, code)
    ace = ACE(name, 0, action, proto, src, sport, dst, dport, icmp)
    while i < len(rest):
        t = rest[i]
        if t == "log":
            ace.log = True
            i += 1
            while i < len(rest) and rest[i] not in ("inactive", "time-range"):
                if rest[i] == "disable":
                    ace.log = False
                i += 1
        elif t == "inactive":
            ace.inactive = True
            i += 1
        elif t == "time-range":
            ace.time_range = rest[i + 1]
            i += 2
        else:
            raise ParseError(f"unexpected token '{t}' in ACE")
    return ace


def _nat_ifaces(tok):
    a, b = tok.strip("()").split(",")
    return a, b


def _nat_addr(m, tok):
    if tok == "interface":
        return ("interface",)
    if tok == "any":
        return ("any",)
    if tok in m.addr_objs:
        return ("obj", tok)
    if tok in m.addr_groups:
        return ("grp", tok)
    if is_ipv4(tok):
        return ("inline", AddrObj(f"H_{tok}", "host", tok))
    raise ParseError(f"undefined NAT object '{tok}'")


_PAT_POOL_OPTS = ("round-robin", "extended", "flat", "include-reserve", "block-allocation")


def _literal_like(m, tok, real_ref):
    """ASA: a literal mapped IP for a subnet/range object means a mapped block of the same size."""
    from .common import int2ip
    o = m.ref_single_obj(real_ref) if real_ref[0] in ("obj", "inline") else None
    if o is not None and o.kind == "subnet":
        return ("inline", AddrObj(f"N_{tok}_{o.v2}", "subnet", tok, o.v2))
    if o is not None and o.kind == "range":
        size = ip2int(o.v2) - ip2int(o.v1)
        return ("inline", AddrObj(f"R_{tok}", "range", tok, int2ip(ip2int(tok) + size)))
    return _nat_addr(m, tok)


def _parse_object_nat(m, objname, tokens, line, order):
    real_if, mapped_if = _nat_ifaces(tokens[1])
    ntype = tokens[2]
    n = NatRule(2, "object", real_if, mapped_if, ntype, ("obj", objname), None,
                obj_name=objname, raw=line.strip(), order=order)
    i = 3
    if ntype == "dynamic":
        if tokens[i] == "pat-pool":
            n.pat_pool = True
            i += 1
        n.mapped_src = _nat_addr(m, tokens[i])
        i += 1
        while i < len(tokens) and tokens[i] in ("interface",) + _PAT_POOL_OPTS:
            if tokens[i] == "interface":
                n.pat_interface_fallback = True
            i += 1
    elif ntype == "static":
        n.mapped_src = _literal_like(m, tokens[i], n.real_src) if is_ipv4(tokens[i]) else _nat_addr(m, tokens[i])
        i += 1
    else:
        raise ParseError(f"unknown NAT type {ntype}")
    while i < len(tokens):
        t = tokens[i]
        if t == "service":
            proto = proto_num(tokens[i + 1])
            n.service = (proto, port_num(tokens[i + 2]), port_num(tokens[i + 3]))
            i += 4
        elif t == "route-lookup":
            n.route_lookup = True
            i += 1
        elif t in ("no-proxy-arp", "dns", "net-to-net"):
            i += 1
        else:
            raise ParseError(f"unsupported NAT option '{t}'")
    return n


def _parse_twice_nat(m, tokens, line, order):
    real_if, mapped_if = _nat_ifaces(tokens[1])
    i = 2
    section = 1
    if tokens[i] == "after-auto":
        section = 3
        i += 1
    position = None
    if tokens[i] == "line":
        position = int(tokens[i + 1])
        i += 2
    elif tokens[i].isdigit():
        position = int(tokens[i])
        i += 1
    if tokens[i] != "source":
        raise ParseError("twice NAT without 'source' keyword")
    ntype = tokens[i + 1]
    real_src = _nat_addr(m, tokens[i + 2])
    pat_pool = False
    j = i + 3
    if ntype == "dynamic" and tokens[j] == "pat-pool":
        pat_pool = True
        j += 1
    mapped_src = (_literal_like(m, tokens[j], real_src) if ntype == "static" and is_ipv4(tokens[j])
                  else _nat_addr(m, tokens[j]))
    i = j + 1
    n = NatRule(section, "twice", real_if, mapped_if, ntype, real_src, mapped_src,
                raw=line.strip(), order=order, position=position, pat_pool=pat_pool)
    while i < len(tokens):
        t = tokens[i]
        if t == "interface" and ntype == "dynamic":
            n.pat_interface_fallback = True
            i += 1
        elif t in _PAT_POOL_OPTS and pat_pool:
            i += 1
        elif t == "destination":
            if tokens[i + 1] != "static":
                raise ParseError("only 'destination static' is valid")
            n.dst_mapped = _nat_addr(m, tokens[i + 2])
            n.dst_real = _nat_addr(m, tokens[i + 3])
            i += 4
        elif t == "service":
            sa, sb = tokens[i + 1], tokens[i + 2]
            for s in (sa, sb):
                if s not in m.svc_objs:
                    raise ParseError(f"undefined service object '{s}'")
            oa, ob = m.svc_objs[sa].atoms[0], m.svc_objs[sb].atoms[0]
            if oa.proto not in (6, 17) or oa.proto != ob.proto:
                raise ParseError("NAT service objects must both be tcp or both udp")
            if bool(oa.dports) != bool(ob.dports) or (not oa.dports and not (oa.sports and ob.sports)):
                raise ParseError("NAT service objects must both specify destination ports or both source ports")
            n.service = (sa, sb)
            i += 3
        elif t == "route-lookup":
            n.route_lookup = True
            i += 1
        elif t == "unidirectional":
            n.unidirectional = True
            i += 1
        elif t == "inactive":
            n.inactive = True
            i += 1
        elif t in ("no-proxy-arp", "dns"):
            i += 1
        elif t == "description":
            n.desc = " ".join(tokens[i + 1:])
            break
        else:
            raise ParseError(f"unsupported twice-NAT option '{t}'")
    if n.service:
        da = m.svc_objs[n.service[0]].atoms[0]
        if da.dports and not n.dst_mapped:
            raise ParseError("destination port translation requires a 'destination static' clause")
        if not da.dports and ntype == "dynamic":
            raise ParseError("source dynamic NAT does not support source port translation")
    return n


def _post_checks(m):
    for n in m.nats:
        if n.kind == "twice" and n.dst_mapped and n.dst_mapped == n.dst_real and not n.route_lookup \
                and n.mapped_if != "any":
            try:
                ivs = m.ref_intervals(n.dst_real)
            except KeyError:
                continue
            if any(b - a > 2 ** 24 for a, b in ivs):
                m.warn(0, n.raw, f"ASA diverts ALL matching traffic to '{n.mapped_if}' (identity destination "
                                 f"without route-lookup). PAN-OS/FortiOS route normally instead - verify intent")
    for ag in m.access_groups:
        if ag.acl not in m.acls:
            m.warn(0, f"access-group {ag.acl}", "access-group refers to undefined ACL")
    for i in m.interfaces:
        if i.nameif and not i.ip and i.addr_mode == "static":
            m.warn(0, f"interface {i.hw}", f"interface '{i.nameif}' has no IPv4 address")
