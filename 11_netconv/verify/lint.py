"""Static checks of generated PAN-OS / FortiOS text: grammar subset, value ranges, name limits,
and that every referenced object exists (and, for FortiOS scripts, is defined before use)."""
import ipaddress
import re
from .sims import pan_tokens, as_list, forti_parse

PAN_PREDEF_APPS = {"any", "icmp"}


def _cidr_ok(s):
    try:
        ipaddress.IPv4Network(s, strict=False)
        return True
    except ValueError:
        return False


def _ports_ok(spec):
    for part in spec.split(","):
        a, _, b = part.partition("-")
        if not (a.isdigit() and (not b or b.isdigit())):
            return False
        lo, hi = int(a), int(b or a)
        if not (1 <= lo <= hi <= 65535):
            return False
    return True


NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\- ]*$")      # PAN-OS WebUI rule for object names
RULE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\- ]*$")       # rule names: letters, digits, space, - _


def lint_pan(text):
    errs = []
    defs = {"addr": set(), "svc": set(), "app": set(), "zone": set(), "if": set()}
    refs = []
    for no, line in enumerate(text.splitlines(), 1):
        try:
            t = pan_tokens(line)
        except ValueError as e:
            errs.append(f"L{no}: tokenize error {e}")
            continue
        if not t or t[0] != "set":
            errs.append(f"L{no}: not a set command")
            continue
        t = t[1:]

        def bad(msg):
            errs.append(f"L{no}: {msg}: {line}")
        try:
            if t[:2] == ["network", "interface"] and t[2] in ("ethernet", "aggregate-ethernet"):
                pat = r"^ethernet\d+/\d+$" if t[2] == "ethernet" else r"^ae\d+$"
                if not re.match(pat, t[3]):
                    bad("bad interface name")
                if t[2] == "ethernet" and t[4] == "aggregate-group":
                    refs.append(("if", t[5], no))
                    defs["if"].add(t[3])
                    continue
                if t[4] != "layer3":
                    bad("bad interface mode")
                rest = t[5:]
                ifn = t[3]
                if rest[0] == "units":
                    ifn = rest[1]
                    if not ifn.startswith(t[3] + "."):
                        bad("unit name must be parent.N")
                    rest = rest[2:]
                defs["if"].add(ifn)
                if rest[0] == "ip" and not _cidr_ok(rest[1]):
                    bad("bad ip")
                elif rest[0] == "tag" and not (1 <= int(rest[1]) <= 4094):
                    bad("bad tag")
                elif rest[0] == "mtu" and not (576 <= int(rest[1]) <= 9216):
                    bad("bad mtu")
                elif rest[0] == "dhcp-client":
                    kv = dict(zip(rest[1::2], rest[2::2]))
                    if set(kv) - {"enable", "create-default-route"} or set(kv.values()) - {"yes", "no"}:
                        bad("bad dhcp-client")
                elif rest[0] == "pppoe":
                    if rest[1] not in ("enable", "username", "authentication", "create-default-route", "static-address"):
                        bad("bad pppoe attr")
                    if rest[1] == "authentication" and rest[2] not in ("CHAP", "PAP", "auto"):
                        bad("bad pppoe authentication")
                elif rest[0] == "lacp":
                    if rest[1:3] != ["enable", "yes"] or rest[3:4] != ["mode"] or rest[4] not in ("active", "passive"):
                        bad("bad lacp")
                elif rest[0] not in ("ip", "tag", "comment", "mtu", "dhcp-client", "pppoe", "lacp"):
                    bad("unknown interface attr")
            elif t[0] == "zone":
                if len(t[1]) > 31 or not NAME_RE.match(t[1]):
                    bad("zone name > 31")
                if t[2:4] != ["network", "layer3"]:
                    bad("zone syntax")
                defs["zone"].add(t[1])
                refs += [("if", x, no) for x in as_list(t[4])]
            elif t[:2] == ["network", "virtual-router"] and NAME_RE.match(t[2]) and len(t[2]) <= 31:
                if t[3] == "interface":
                    refs += [("if", x, no) for x in as_list(t[4])]
                elif t[3:6] == ["routing-table", "ip", "static-route"]:
                    kv = dict(zip(t[7::2], t[8::2]))
                    if t[9:11] != ["nexthop", "ip-address"] or not _cidr_ok(t[t.index("destination") + 1]):
                        bad("static-route syntax")
                    refs.append(("if", t[8], no))
                else:
                    bad("unknown virtual-router attr")
            elif t[0] == "address":
                if len(t[1]) > 63 or not NAME_RE.match(t[1]):
                    bad("address name invalid")
                defs["addr"].add(t[1])
                if t[2] == "ip-netmask" and not _cidr_ok(t[3]):
                    bad("bad ip-netmask")
                elif t[2] == "ip-range":
                    a, b = t[3].split("-")
                    if int(ipaddress.IPv4Address(a)) > int(ipaddress.IPv4Address(b)):
                        bad("range reversed")
                elif t[2] not in ("ip-netmask", "ip-range", "fqdn", "description"):
                    bad("unknown address type")
            elif t[0] == "address-group":
                if len(t[1]) > 63 or not NAME_RE.match(t[1]):
                    bad("address-group name invalid")
                defs["addr"].add(t[1])
                if t[2] == "static":
                    refs += [("addr", x, no) for x in as_list(t[3])]
                elif t[2] != "description":
                    bad("address-group syntax")
            elif t[:2] == ["shared", "alg-override"]:
                if len(t) != 6 or t[2] != "application" or t[3] not in ("sip", "sccp", "teredo", "unistim") \
                        or t[4:] not in (["alg-disabled", "yes"], ["alg-disabled", "no"]):
                    bad("alg-override (only sccp/sip/teredo/unistim)")
            elif t[:3] == ["deviceconfig", "setting", "session"]:
                rng = {"timeout-tcp": 15999999, "timeout-udp": 1599999, "timeout-icmp": 15999999,
                       "timeout-tcp-half-closed": 604800, "timeout-sctp": 604800, "timeout-tcp-init": 60,
                       "timeout-tcp-handshake": 60, "timeout-tcp-time-wait": 600}
                if t[3] not in rng or not 1 <= int(t[4]) <= rng[t[3]]:
                    bad("session timeout key/range")
            elif t[0] == "service" and "override" in t:
                i = t.index("override")
                if t[i + 1] != "yes":
                    bad("override must be yes")
                kv = dict(zip(t[i + 2::2], t[i + 3::2]))
                if set(kv) - {"timeout", "halfclose-timeout", "timewait-timeout"} or \
                        any(not 1 <= int(v) <= 604800 for v in kv.values()):
                    bad("bad service override")
            elif t[0] == "service":
                defs["svc"].add(t[1])
                kv = dict(zip(t[2::2], t[3::2]))
                if kv.get("protocol") not in ("tcp", "udp") or not _ports_ok(kv.get("port", "")):
                    bad("service protocol/port invalid")
                if "source-port" in kv and not _ports_ok(kv["source-port"]):
                    bad("bad source-port")
                if set(kv) - {"protocol", "port", "source-port"}:
                    bad("unknown service attr")
            elif t[0] == "service-group":
                defs["svc"].add(t[1])
                if t[2] != "members":
                    bad("service-group syntax")
                refs += [("svc", x, no) for x in as_list(t[3])]
            elif t[0] == "application":
                if len(t[1]) > 31:
                    bad("application name > 31")
                defs["app"].add(t[1])
                if t[2] == "category":
                    if t[2:] != ["category", "networking", "subcategory", "ip-protocol", "technology",
                                 "network-protocol", "risk", "1"]:
                        bad("application header")
                elif t[2] == "default":
                    if t[3] == "ident-by-icmp-type":
                        if t[4] != "type" or not 0 <= int(t[5]) <= 255:
                            bad("icmp type")
                    elif t[3] == "ident-by-ip-protocol":
                        if not 0 <= int(t[4]) <= 255:
                            bad("ip protocol")
                    else:
                        bad("unknown ident")
            elif t[:3] == ["rulebase", "security", "rules"]:
                if len(t[3]) > 63 or not RULE_RE.match(t[3]):
                    bad("rule name invalid (>63 or bad characters)")
                kv = dict(zip(t[4::2], t[5::2]))
                if "from" in kv:
                    need = ["from", "to", "source", "destination", "source-user", "application", "service", "action"]
                    if list(kv) != need:
                        bad("security rule field order/set")
                    if kv["action"] not in ("allow", "deny", "drop"):
                        bad("bad action")
                    refs += [("zone", z, no) for z in as_list(kv["from"]) + as_list(kv["to"]) if z != "any"]
                    refs += [("addr", a, no) for a in as_list(kv["source"]) + as_list(kv["destination"]) if a != "any"]
                    refs += [("svc", s, no) for s in as_list(kv["service"]) if s != "any"]
                    refs += [("app", a, no) for a in as_list(kv["application"]) if a not in PAN_PREDEF_APPS]
                elif not set(kv) <= {"description", "disabled", "negate-destination"}:
                    bad("unknown security rule attr")
            elif t[:3] == ["rulebase", "nat", "rules"]:
                if len(t[3]) > 63 or not RULE_RE.match(t[3]):
                    bad("nat rule name invalid (>63 or bad characters)")
                if t[4] == "from":
                    kv = dict(zip(t[4::2], t[5::2]))
                    if list(kv) != ["from", "to", "source", "destination", "service"]:
                        bad("nat rule fields")
                    if isinstance(kv["to"], list):
                        bad("nat 'to' must be a single zone")
                    refs += [("zone", z, no) for z in as_list(kv["from"]) + [kv["to"]] if z != "any"]
                    refs += [("addr", a, no) for a in as_list(kv["source"]) + as_list(kv["destination"]) if a != "any"]
                    if kv["service"] != "any":
                        refs.append(("svc", kv["service"], no))
                elif t[4] == "source-translation":
                    st = t[5:]
                    if st[:3] == ["dynamic-ip-and-port", "interface-address", "interface"]:
                        refs.append(("if", st[3], no))
                    elif st[0] in ("dynamic-ip-and-port", "dynamic-ip", "static-ip") and st[1] == "translated-address":
                        refs += [("addr", a, no) for a in as_list(st[2])]
                        if len(st) > 3:
                            if st[3:6] != ["fallback", "interface-address", "interface"] or st[0] != "dynamic-ip":
                                bad("bad fallback")
                            refs.append(("if", st[6], no))
                    else:
                        bad("unknown source-translation")
                elif t[4] == "destination-translation":
                    kv = dict(zip(t[5::2], t[6::2]))
                    refs.append(("addr", kv["translated-address"], no))
                    if "translated-port" in kv and not 1 <= int(kv["translated-port"]) <= 65535:
                        bad("translated-port")
                    if set(kv) - {"translated-address", "translated-port"}:
                        bad("unknown destination-translation attr")
                elif t[4] not in ("description", "disabled"):
                    bad("unknown nat attr")
            else:
                bad("command outside supported grammar")
        except (IndexError, ValueError, KeyError) as e:
            bad(f"malformed ({e})")
    for kind, name, no in refs:
        if name not in defs[kind]:
            errs.append(f"L{no}: undefined {kind} '{name}'")
    return errs


FORTI_KEYS = {
    "system settings": {"central-nat", "default-voip-alg-mode"},
    "system session-helper": {"name", "protocol", "port"},
    "voip profile": {"sip", "sccp"},
    "system global": {"udp-idle-timer", "tcp-halfclose-timer", "tcp-halfopen-timer", "tcp-timewait-timer"},
    "user setting": {"auth-timeout", "auth-timeout-type"},
    "system session-ttl": {"default", "port"},
    "system interface": {"vrf", "vdom", "mode", "ip", "allowaccess", "alias", "description", "status", "interface", "vlanid",
                         "type", "member", "lacp-mode", "username", "defaultgw", "mtu-override", "mtu"},
    "system zone": {"interface"},
    "router static": {"dst", "gateway", "device", "distance"},
    "firewall address": {"subnet", "type", "start-ip", "end-ip", "fqdn", "comment"},
    "firewall addrgrp": {"member", "comment"},
    "firewall service custom": {"tcp-portrange", "udp-portrange", "protocol", "icmptype", "icmpcode", "protocol-number",
                                "udp-idle-timer", "tcp-halfclose-timer", "tcp-halfopen-timer"},
    "firewall service group": {"member"},
    "firewall ippool": {"type", "startip", "endip"},
    "firewall vip": {"extip", "mappedip", "extintf", "portforward", "protocol", "extport", "mappedport", "src-filter"},
    "firewall policy": {"name", "srcintf", "dstintf", "srcaddr", "dstaddr", "action", "schedule", "service",
                        "logtraffic", "status", "comments", "session-ttl"},
    "firewall central-snat-map": {"srcintf", "dstintf", "orig-addr", "dst-addr", "nat", "nat-ippool", "status", "comments",
                                  "protocol", "orig-port", "nat-port"},
}
FORTI_PREDEF_SVC = {"ALL", "ALL_ICMP"}


def lint_forti(text, root=None):
    errs = []
    try:
        root = root if root is not None else forti_parse(text)
    except ValueError as e:
        return [str(e)]
    defined = {"if": set(), "zone": set(), "addr": set(["all"]), "svc": set(FORTI_PREDEF_SVC),
               "pool": set(), "vip": set()}

    def need(kind, name, where):
        if name == "any" and kind in ("if", "zone"):
            return
        if kind == "if" and re.match(r"^(port|wan|lan|internal|x)\d+$", name):
            return  # physical ports pre-exist on the appliance
        if name not in defined[kind] and not (kind == "zone" and name in defined["if"]):
            errs.append(f"{where}: '{name}' ({kind}) used before definition / undefined")

    for sec, ents in root.items():
        if sec not in FORTI_KEYS:
            errs.append(f"unknown section 'config {sec}'")
            continue
        if sec == "user setting":
            for k in ents:
                if k not in FORTI_KEYS[sec]:
                    errs.append(f"[{sec}] unknown key {k}")
            if "auth-timeout" in ents and not 1 <= int(ents["auth-timeout"][0]) <= 1440:
                errs.append("[user setting] auth-timeout out of range 1-1440")
            if ents.get("auth-timeout-type", ["idle-timeout"])[0] not in ("idle-timeout", "hard-timeout", "new-session"):
                errs.append("[user setting] bad auth-timeout-type")
            continue
        if sec in ("system settings", "system global"):
            for k in ents:
                if k not in FORTI_KEYS[sec]:
                    errs.append(f"[{sec}] unknown key {k}")
            if sec == "system settings" and "default-voip-alg-mode" in ents and \
                    ents["default-voip-alg-mode"][0] not in ("proxy-based", "kernel-helper-based"):
                errs.append("[system settings] bad default-voip-alg-mode")
            if sec == "system global":
                for k in ("udp-idle-timer", "tcp-halfclose-timer", "tcp-halfopen-timer"):
                    if k in ents and not 1 <= int(ents[k][0]) <= 86400:
                        errs.append(f"[{sec}] {k} out of range")
                if "tcp-timewait-timer" in ents and not 0 <= int(ents["tcp-timewait-timer"][0]) <= 300:
                    errs.append(f"[{sec}] tcp-timewait-timer out of range 0-300")
            continue
        if sec == "system session-helper":
            names = {"ftp", "tftp", "ras", "h323", "tns", "mms", "sip", "pptp", "rtsp", "dns-udp", "dns-tcp",
                     "pmap", "rsh", "dcerpc", "mgcp"}
            for hid, kv in ents.items():
                if kv is None:
                    continue
                if set(kv) != {"name", "protocol", "port"} or kv["name"][0] not in names or \
                        kv["protocol"][0] not in ("6", "17") or not 1 <= int(kv["port"][0]) <= 65535:
                    errs.append(f"[session-helper {hid}] bad entry")
            continue
        if sec == "voip profile":
            for pn, kv in ents.items():
                for sub, v in kv.items():
                    if sub not in ("sip", "sccp") or set(v) - {"status", "provisional-invite-expiry-time"} or \
                            v.get("status", ["enable"])[0] not in ("enable", "disable"):
                        errs.append(f"[voip profile {pn}] bad {sub}")
                    pie = v.get("provisional-invite-expiry-time")
                    if pie and not 10 <= int(pie[0]) <= 3600:
                        errs.append(f"[voip profile {pn}] provisional-invite-expiry-time out of range 10-3600")
            continue
        if sec == "system session-ttl":
            if "default" in ents and ents["default"][0] != "never" and not 300 <= int(ents["default"][0]) <= 2764800:
                errs.append("[system session-ttl] default out of range 300-2764800")
            for pid, kv in ents.get("port", {}).items():
                if set(kv) - {"protocol", "start-port", "end-port", "timeout"}:
                    errs.append(f"[session-ttl port {pid}] unknown keys")
                t = kv.get("timeout", ["300"])[0]
                if not (t == "never" or (t.isdigit() and 1 <= int(t) <= 2764800)):
                    errs.append(f"[session-ttl port {pid}] timeout out of range 1-2764800/never")
                if kv.get("protocol", ["0"])[0] in ("6", "17") and ("start-port" in kv) != ("end-port" in kv):
                    errs.append(f"[session-ttl port {pid}] start-port and end-port must both be set")
            continue
        for name, kv in ents.items():
            where = f"[{sec}] {name}"
            unk = set(kv) - FORTI_KEYS[sec]
            if unk:
                errs.append(f"{where}: unknown keys {unk}")
            try:
                if sec == "system interface":
                    if len(name) > 15:
                        errs.append(f"{where}: interface name > 15")
                    if "ip" in kv:
                        ipaddress.IPv4Network(f"{kv['ip'][0]}/{kv['ip'][1]}", strict=False)
                    if "interface" in kv:
                        need("if", kv["interface"][0], where)
                        if not 1 <= int(kv["vlanid"][0]) <= 4094:
                            errs.append(f"{where}: bad vlanid")
                    if "type" in kv:
                        if kv["type"][0] not in ("aggregate", "redundant"):
                            errs.append(f"{where}: bad type")
                        for mm in kv.get("member", []):
                            need("if", mm, where)
                        if kv["type"][0] == "aggregate" and kv.get("lacp-mode", ["active"])[0] not in ("active", "passive", "static"):
                            errs.append(f"{where}: bad lacp-mode")
                    mode = kv.get("mode", ["static"])[0]
                    if mode not in ("static", "dhcp", "pppoe"):
                        errs.append(f"{where}: bad mode")
                    if "mtu" in kv and (kv.get("mtu-override", [""])[0] != "enable" or not 68 <= int(kv["mtu"][0]) <= 9216):
                        errs.append(f"{where}: mtu needs mtu-override enable / range")
                    defined["if"].add(name)
                elif sec == "system zone":
                    if len(name) > 35:
                        errs.append(f"{where}: zone name > 35")
                    for i in kv["interface"]:
                        need("if", i, where)
                    defined["zone"].add(name)
                elif sec == "router static":
                    ipaddress.IPv4Network(f"{kv['dst'][0]}/{kv['dst'][1]}")
                    ipaddress.IPv4Address(kv["gateway"][0])
                    need("if", kv["device"][0], where)
                elif sec == "firewall address":
                    if len(name) > 79:
                        errs.append(f"{where}: name > 79")
                    typ = kv.get("type", ["ipmask"])[0]
                    if typ == "ipmask":
                        ipaddress.IPv4Network(f"{kv['subnet'][0]}/{kv['subnet'][1]}", strict=False)
                    elif typ == "iprange":
                        if int(ipaddress.IPv4Address(kv["start-ip"][0])) > int(ipaddress.IPv4Address(kv["end-ip"][0])):
                            errs.append(f"{where}: range reversed")
                    defined["addr"].add(name)
                elif sec == "firewall addrgrp":
                    for mm in kv["member"]:
                        need("addr", mm, where)
                    defined["addr"].add(name)
                elif sec == "firewall service custom":
                    for k in ("tcp-portrange", "udp-portrange"):
                        for ent in kv.get(k, []):
                            for part in ent.split(":"):
                                lo, _, hi = part.partition("-")
                                if not 1 <= int(lo) <= int(hi or lo) <= 65535:
                                    errs.append(f"{where}: bad port range {ent}")
                    defined["svc"].add(name)
                elif sec == "firewall service group":
                    for mm in kv["member"]:
                        need("svc", mm, where)
                    defined["svc"].add(name)
                elif sec == "firewall ippool":
                    if int(ipaddress.IPv4Address(kv["startip"][0])) > int(ipaddress.IPv4Address(kv["endip"][0])):
                        errs.append(f"{where}: pool reversed")
                    if kv["type"][0] not in ("overload", "one-to-one", "fixed-port-range", "port-block-allocation"):
                        errs.append(f"{where}: bad pool type")
                    defined["pool"].add(name)
                elif sec == "firewall vip":
                    def size(s):
                        a, _, b = s.partition("-")
                        return int(ipaddress.IPv4Address(b or a)) - int(ipaddress.IPv4Address(a))
                    if size(kv["extip"][0]) != size(kv["mappedip"][0]):
                        errs.append(f"{where}: extip/mappedip size differ")
                    need("if", kv["extintf"][0], where)
                    defined["vip"].add(name)
                    defined["addr"].add(name)
                elif sec == "firewall policy":
                    if len(kv["name"][0]) > 35:
                        errs.append(f"{where}: policy name > 35")
                    for z in kv["srcintf"] + kv["dstintf"]:
                        need("zone", z, where)
                    for a in kv["srcaddr"] + kv["dstaddr"]:
                        need("addr", a, where)
                        if a in defined["vip"]:
                            errs.append(f"{where}: VIP referenced in policy (not allowed in central-NAT mode)")
                    for s in kv["service"]:
                        need("svc", s, where)
                    if kv["action"][0] not in ("accept", "deny"):
                        errs.append(f"{where}: bad action")
                    if "session-ttl" in kv and not (kv["session-ttl"][0] in ("0", "never") or
                                                    (kv["session-ttl"][0].isdigit() and 300 <= int(kv["session-ttl"][0]) <= 2764800)):
                        errs.append(f"{where}: session-ttl out of range")
                elif sec == "firewall central-snat-map":
                    for z in kv["srcintf"] + kv["dstintf"]:
                        need("zone", z, where)
                    for a in kv["orig-addr"] + kv["dst-addr"]:
                        need("addr", a, where)
                    if "nat-ippool" in kv:
                        need("pool", kv["nat-ippool"][0], where)
            except (KeyError, ValueError, IndexError) as e:
                errs.append(f"{where}: malformed ({e!r})")
    return errs
